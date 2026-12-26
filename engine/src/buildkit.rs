//! Buildx's Docker driver opens two HTTP upgrades. The control connection
//! carries gRPC. The session connection carries a raw, reverse HTTP/2 stream
//! that standalone buildkitd expects inside Control.Session BytesMessages.
use super::*;
use hyper::{body::Incoming, client::conn::http2::SendRequest, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use prost::{
    encoding::{decode_key, decode_varint, encode_key, encode_varint, skip_field, WireType},
    Message,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_stream::StreamExt;

#[derive(Message)]
struct Chunk {
    #[prost(bytes = "vec", tag = "1")]
    data: Vec<u8>,
}

const MAX: usize = 16 * 1024 * 1024;
const SOLVE: &str = "/moby.buildkit.v1.Control/Solve";
const SESSION: &str = "/moby.buildkit.v1.Control/Session";

fn invalid(e: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}
fn record(msg: &[u8]) -> Vec<u8> {
    let mut b = vec![0];
    b.extend((msg.len() as u32).to_be_bytes());
    b.extend(msg);
    b
}
fn length(b: &[u8]) -> io::Result<usize> {
    if b.len() < 5 || b[0] != 0 {
        return Err(invalid("expected uncompressed gRPC frame"));
    }
    let n = u32::from_be_bytes(b[1..5].try_into().unwrap()) as usize;
    if n > MAX {
        return Err(invalid("oversized gRPC frame"));
    }
    Ok(n)
}

#[derive(Message)]
struct Attribute {
    #[prost(string, tag = "1")]
    key: String,
    #[prost(string, tag = "2")]
    value: String,
}

// The Docker driver sends familiar names. containerd indexes fully qualified
// names, so the image exporter must store the same key that pull/inspect use.
fn canonical_name(name: &str) -> String {
    if matches!(name, "" | "*") {
        return name.to_owned();
    }
    let mut full = match name.split_once('/') {
        None => format!("docker.io/library/{name}"),
        Some(("docker.io" | "index.docker.io", path)) if !path.contains('/') => {
            format!("docker.io/library/{path}")
        }
        Some((host, _)) if host.contains(['.', ':']) || host == "localhost" => name.to_owned(),
        _ => format!("docker.io/{name}"),
    };
    if !full.rsplit('/').next().unwrap().contains([':', '@']) {
        full.push_str(":latest")
    }
    full
}

// Keep unknown protobuf fields byte for byte. Translate the Docker-specific
// exporter and its name attribute, leaving the build definition opaque.
fn translate(mut buf: &[u8], nested: bool) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(buf.len());
    while !buf.is_empty() {
        let start = buf;
        let (tag, wire) = decode_key(&mut buf).map_err(invalid)?;
        if wire == WireType::LengthDelimited
            && matches!((nested, tag), (false, 3 | 4 | 13) | (true, 1 | 2))
        {
            let n = usize::try_from(decode_varint(&mut buf).map_err(invalid)?).map_err(invalid)?;
            let (field, rest) = buf
                .split_at_checked(n)
                .ok_or_else(|| invalid("truncated solve field"))?;
            buf = rest;
            let value = if !nested && tag == 13 {
                translate(field, true)?
            } else if matches!((nested, tag), (false, 4) | (true, 2)) {
                match Attribute::decode(field) {
                    Ok(mut a) if a.key == "name" => {
                        a.value = a
                            .value
                            .split(',')
                            .map(canonical_name)
                            .collect::<Vec<_>>()
                            .join(",");
                        a.encode_to_vec()
                    }
                    _ => field.to_vec(),
                }
            } else if field == b"moby" {
                b"image".to_vec()
            } else {
                field.to_vec()
            };
            encode_key(tag, wire, &mut out);
            encode_varint(value.len() as u64, &mut out);
            out.extend(value);
        } else {
            skip_field(wire, tag, &mut buf, Default::default()).map_err(invalid)?;
            out.extend(&start[..start.len() - buf.len()]);
        }
    }
    Ok(out)
}

async fn forward(
    mut backend: SendRequest<Body>,
    req: Request<Incoming>,
) -> io::Result<Response<Incoming>> {
    let (mut parts, body) = req.into_parts();
    let body = if parts.uri.path() == SOLVE {
        let data = to_bytes(Body::new(body), MAX + 5).await.map_err(invalid)?;
        if length(&data)? + 5 != data.len() {
            return Err(invalid("invalid Solve frame"));
        }
        parts.headers.remove(header::CONTENT_LENGTH);
        Body::from(record(&translate(&data[5..], false)?))
    } else {
        Body::new(body)
    };
    backend.ready().await.map_err(io::Error::other)?;
    backend
        .send_request(Request::from_parts(parts, body))
        .await
        .map_err(io::Error::other)
}

async fn session(
    mut backend: SendRequest<Body>,
    client: hyper::upgrade::Upgraded,
    headers: axum::http::HeaderMap,
) -> io::Result<()> {
    let (tx, body) = stream::channel();
    let mut req = Request::builder()
        .method("POST")
        .uri(format!("http://localhost{SESSION}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(body)
        .map_err(invalid)?;
    for (k, v) in &headers {
        if k.as_str().starts_with("x-docker-expose-session-") {
            req.headers_mut().append(k, v.clone());
        }
    }
    let (mut r, mut w) = tokio::io::split(TokioIo::new(client));
    let send = async move {
        let mut buf = [0; 32768];
        loop {
            let n = r.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            let msg = Chunk {
                data: buf[..n].to_vec(),
            };
            if tx.send(Ok(record(&msg.encode_to_vec()))).await.is_err() {
                break;
            }
        }
        Ok(())
    };
    let receive = async move {
        let res = backend.send_request(req).await.map_err(io::Error::other)?;
        let mut stream = Body::new(res.into_body()).into_data_stream();
        let mut buf = Vec::new();
        while let Some(chunk) = stream.next().await {
            buf.extend(chunk.map_err(invalid)?);
            while buf.len() >= 5 {
                let n = length(&buf)? + 5;
                if buf.len() < n {
                    break;
                }
                let msg = Chunk::decode(&buf[5..n]).map_err(invalid)?;
                w.write_all(&msg.data).await?;
                buf.drain(..n);
            }
        }
        Ok(())
    };
    tokio::select! {result=send=>result,result=receive=>result}
}

pub async fn connect(e: Shared, mut req: Request, is_session: bool) -> Result<Response> {
    let socket = tokio::net::UnixStream::connect(&e.opt.buildkit)
        .await
        .map_err(|err| {
            Error(
                StatusCode::SERVICE_UNAVAILABLE,
                format!("BuildKit unavailable: {err}"),
            )
        })?;
    let (backend, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(socket))
            .await
            .map_err(internal)?;
    tokio::spawn(connection);
    let upgraded = hyper::upgrade::on(&mut req);
    tokio::spawn(async move {
        let Ok(client) = upgraded.await else { return };
        let result = if is_session {
            session(backend, client, req.into_parts().0.headers).await
        } else {
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(
                    client,
                    service_fn(move |request| forward(backend.clone(), request)),
                )
                .await
                .map_err(io::Error::other)
        };
        if let Err(err) = result {
            eprintln!("BuildKit connection: {err}")
        }
    });
    Ok(stream::upgrade("h2c"))
}

#[test]
fn only_exporter_names_change() {
    let buf = b"\x0a\x04moby\x1a\x04moby\x6a\x0c\x0a\x04moby\x12\x04moby";
    assert_eq!(
        translate(buf, false).unwrap(),
        b"\x0a\x04moby\x1a\x05image\x6a\x0d\x0a\x05image\x12\x04moby"
    );
    assert!(translate(&buf[..buf.len() - 1], false).is_err());
}
