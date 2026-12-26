//! A short replay window for clients that read the daemon clock before
//! subscribing. Publish and snapshot share one lock, never held across I/O.
use super::*;
use std::{collections::VecDeque, time::Duration};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

const MAX_EVENTS: usize = 256;
const MAX_BYTES: usize = 8 * 1024 * 1024;

#[derive(Default)]
struct History {
    bytes: usize,
    records: VecDeque<(Arc<Value>, usize)>,
}

pub struct Events {
    recent: Mutex<History>,
    live: broadcast::Sender<Arc<Value>>,
}

impl Default for Events {
    fn default() -> Self {
        Self {
            recent: Mutex::default(),
            live: broadcast::channel(512).0,
        }
    }
}

impl Events {
    pub fn subscribe(&self) -> broadcast::Receiver<Arc<Value>> {
        self.live.subscribe()
    }

    fn publish(&self, mut event: Value) {
        let mut history = self.recent.lock().unwrap();
        let ns = now();
        event["time"] = json!(ns / 1_000_000_000);
        event["timeNano"] = json!(ns);
        let size = event.to_string().len() + 1;
        let event = Arc::new(event);
        history.records.push_back((event.clone(), size));
        history.bytes += size;
        while history.records.len() > MAX_EVENTS || history.bytes > MAX_BYTES {
            history.bytes -= history.records.pop_front().unwrap().1;
        }
        let _ = self.live.send(event);
    }

    fn snapshot(&self, since: Option<i64>) -> (Vec<Arc<Value>>, broadcast::Receiver<Arc<Value>>) {
        let history = self.recent.lock().unwrap();
        let rx = self.subscribe();
        let replay = history
            .records
            .iter()
            .filter(|(v, _)| since.is_some_and(|s| nanos(v) >= s))
            .map(|(v, _)| v.clone())
            .collect();
        (replay, rx)
    }
}

impl Engine {
    pub fn event(&self, kind: &str, action: &str, id: &str, attrs: &Value) {
        self.events.publish(json!({
            "Type":kind, "Action":action, "Actor":{"ID":id,"Attributes":attrs}, "scope":"local"
        }));
    }
}

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp_nanos() as i64
}

fn nanos(event: &Value) -> i64 {
    event["timeNano"].as_i64().unwrap()
}

fn bound(s: &str) -> Result<Option<i64>> {
    if s.is_empty() {
        return Ok(None);
    }
    let invalid = || bad("invalid event timestamp");
    if let Ok(t) = OffsetDateTime::parse(s, &Rfc3339) {
        return t
            .unix_timestamp_nanos()
            .try_into()
            .map(Some)
            .map_err(|_| invalid());
    }
    let (seconds, fraction) = s.split_once('.').unwrap_or((s, "0"));
    if seconds.is_empty()
        || fraction.is_empty()
        || fraction.len() > 9
        || !seconds
            .bytes()
            .chain(fraction.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return Err(invalid());
    }
    let subsec =
        fraction.parse::<i64>().map_err(|_| invalid())? * 10i64.pow(9 - fraction.len() as u32);
    seconds
        .parse::<i64>()
        .ok()
        .and_then(|s| s.checked_mul(1_000_000_000))
        .and_then(|s| s.checked_add(subsec))
        .map(Some)
        .ok_or_else(invalid)
}

fn matches(filters: &Value, event: &Value) -> bool {
    if entries(filters).next().is_none() {
        return true;
    }
    let actor = &event["Actor"];
    let obj = json!({"Id":actor["ID"], "Name":actor["Attributes"]["name"],
        "Labels":actor["Attributes"], "Type":event["Type"], "Action":event["Action"],
        "Scope":event["scope"]});
    adapter::matches_filters(filters, &obj)
}

pub fn stream(e: Shared, q: &Query) -> Result<Response> {
    let filters = q.filters()?;
    let since = bound(q.get("since"))?;
    let until = bound(q.get("until"))?;
    let (replay, mut live) = e.events.snapshot(since);
    let (tx, body) = stream::channel();
    tokio::spawn(async move {
        let send = |v: Arc<Value>| tx.send(Ok(format!("{v}\n").into_bytes()));
        for event in replay {
            if until.is_none_or(|t| nanos(&event) <= t)
                && matches(&filters, &event)
                && send(event).await.is_err()
            {
                return;
            }
        }
        let deadline = until.map(|t| Duration::from_nanos(t.saturating_sub(now()).max(0) as u64));
        let timer = tokio::time::sleep(deadline.unwrap_or_default());
        tokio::pin!(timer);
        loop {
            tokio::select! {
                // An event published during replay may already be in the
                // live queue when the timer fires. Drain through the cutoff.
                biased;
                _ = tx.closed() => return,
                event = live.recv() => {
                    let v = match event {
                        Ok(v) => v,
                        Err(broadcast::error::RecvError::Closed) => return,
                        Err(err) => {
                            let _ = tx.send(Err(io::Error::other(err))).await;
                            return;
                        }
                    };
                    if until.is_some_and(|t| nanos(&v) > t) {
                        return;
                    }
                    if since.is_none_or(|t| nanos(&v) >= t) && matches(&filters, &v)
                        && send(v).await.is_err() {
                        return;
                    }
                },
                _ = &mut timer, if deadline.is_some() => return,
            }
        }
    });
    Ok(([(header::CONTENT_TYPE, "application/json")], body).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_event_timestamps() {
        assert_eq!(bound("").unwrap(), None);
        assert_eq!(bound("1.000000001").unwrap(), Some(1_000_000_001));
        assert_eq!(
            bound("1.1").unwrap(),
            bound("1970-01-01T00:00:01.100Z").unwrap()
        );
        for invalid in ["1.", "nan", "1.0000000000", "999999999999", "0.1.2"] {
            assert!(bound(invalid).is_err());
        }
    }

    #[test]
    fn replay_and_live_have_one_boundary() {
        let events = Events::default();
        for i in 0..=MAX_EVENTS {
            events.publish(json!({"n":i}));
        }
        assert!(events.snapshot(None).0.is_empty());
        let (records, mut rx) = events.snapshot(Some(0));
        events.publish(json!({"n":MAX_EVENTS+1}));
        assert_eq!(records.len(), MAX_EVENTS);
        assert_eq!(records.first().unwrap()["n"], 1);
        assert_eq!(records.last().unwrap()["n"], MAX_EVENTS);
        assert_eq!(rx.try_recv().unwrap()["n"], MAX_EVENTS + 1);
        assert!(rx.try_recv().is_err());
    }
}
