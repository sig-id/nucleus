//! Translate Docker host-device, CDI and GPU requests without passing
//! arbitrary strings to nerdctl's CSV and colon-delimited option parsers.
use super::*;
use std::{collections::HashSet, os::unix::fs::FileTypeExt};

fn access(mode: &str) -> Result<()> {
    if mode.is_empty()
        || mode.len() > 3
        || !mode.bytes().all(|b| b"rwm".contains(&b))
        || mode.bytes().collect::<HashSet<_>>().len() != mode.len()
    {
        return Err(bad("expected a nonempty subset of rwm"));
    }
    Ok(())
}

fn device_path(path: &str) -> Result<()> {
    if !path.starts_with('/')
        || path.contains([':', ',', '"', '\n', '\r', '\0'])
        || path[1..].split('/').any(|s| matches!(s, "" | "." | ".."))
    {
        return Err(bad("invalid device path"));
    }
    Ok(())
}

fn mapping(v: &Value) -> Result<String> {
    let src = string(&v["PathOnHost"]);
    let dst = string(&v["PathInContainer"]);
    let mode = string(&v["CgroupPermissions"]);
    device_path(src)?;
    device_path(dst)?;
    access(mode)?;
    let file = fs::metadata(src)
        .map_err(|_| bad(format!("cannot stat device {src}")))?
        .file_type();
    if !file.is_char_device() && !file.is_block_device() {
        return Err(bad("expected a character or block device"));
    }
    Ok(format!("--device={src}:{dst}:{mode}"))
}

fn rule(s: &str) -> Result<String> {
    let mut fields = s.split_ascii_whitespace();
    let (Some(kind @ ("b" | "c" | "a")), Some(numbers), Some(mode), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err(bad("invalid device cgroup rule"));
    };
    let (major, minor) = numbers
        .split_once(':')
        .ok_or_else(|| bad("expected major:minor"))?;
    for part in [major, minor] {
        if part != "*"
            && (kind == "a"
                || !part.bytes().all(|b| b.is_ascii_digit())
                || part.parse::<u32>().is_err())
        {
            return Err(bad("invalid major or minor device number"));
        }
    }
    access(mode)?;
    Ok(format!(
        "--device-cgroup-rule={kind} {major}:{minor} {mode}"
    ))
}

fn identifier(s: &str) -> bool {
    s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn request(args: &mut Vec<String>, v: &Value) -> Result<()> {
    if !v.is_object() || !(v["Driver"].is_null() || v["Driver"].is_string()) {
        return Err(bad("invalid device request"));
    }
    if !v["Options"].is_null() && !v["Options"].as_object().is_some_and(|o| o.is_empty()) {
        return Err(unsupported("device driver options"));
    }
    let driver = string(&v["Driver"]);
    let ids = create::strings(&v["DeviceIDs"])?;
    let count = match &v["Count"] {
        Value::Null => 0,
        value => value.as_i64().ok_or_else(|| bad("invalid device count"))?,
    };
    if !(-1..=256).contains(&count)
        || ids.len() > 256
        || (count != 0 && !ids.is_empty())
        || ids.iter().collect::<HashSet<_>>().len() != ids.len()
    {
        return Err(bad(
            "expected unique device IDs or a count of all or 1..256",
        ));
    }
    let caps = &v["Capabilities"];
    if driver == "cdi" {
        if count != 0 || ids.is_empty() || !(caps.is_null() || caps == &json!([])) {
            return Err(bad("CDI requires qualified device IDs only"));
        }
        for id in ids {
            let Some((vendor, class, name)) = id
                .split_once('/')
                .and_then(|(v, rest)| rest.split_once('=').map(|(c, n)| (v, c, n)))
            else {
                return Err(bad("expected vendor/class=device"));
            };
            if ![vendor, class, name].into_iter().all(identifier) {
                return Err(bad("invalid CDI device name"));
            }
            args.push(format!("--device={id}"));
        }
        return Ok(());
    }
    if !matches!(driver, "" | "nvidia" | "amd") || caps != &json!([["gpu"]]) {
        return Err(unsupported("unsupported device driver or capability set"));
    }
    if ids.iter().any(|id| !identifier(id)) || (count == 0 && ids.is_empty()) {
        return Err(bad("expected GPU IDs or a nonzero count"));
    }
    // An explicit vendor must never be substituted by auto-detection.
    if driver.is_empty() {
        if count == -1 {
            args.push("--gpus=all".into());
        } else if count > 0 {
            args.push(format!("--gpus={count}"));
        } else {
            for id in ids {
                args.push(format!("--gpus=device={id}"));
            }
        }
    } else {
        let devices = match count {
            -1 => vec!["all".into()],
            0 => ids,
            n => (0..n).map(|i| i.to_string()).collect(),
        };
        for id in devices {
            args.push(format!("--device={driver}.com/gpu={id}"));
        }
    }
    Ok(())
}

pub fn plan(args: &mut Vec<String>, h: &Value, hardened: bool, rootless: bool) -> Result<()> {
    let privileged = h["Privileged"] == true;
    let requested = ["Devices", "DeviceRequests", "DeviceCgroupRules"]
        .iter()
        .any(|k| !array(&h[*k]).is_empty());
    if hardened && (privileged || requested) {
        return Err(unsupported(
            "hardened workloads cannot request privilege or devices",
        ));
    }
    if rootless && requested {
        return Err(unsupported("device grants require a rootful engine"));
    }
    if privileged {
        args.push("--privileged".into());
        if rootless {
            args.push("--security-opt=privileged-without-host-devices=true".into());
        }
    }
    let mut destinations = HashSet::new();
    for device in array(&h["Devices"]) {
        args.push(mapping(device)?);
        if !destinations.insert(string(&device["PathInContainer"])) {
            return Err(bad("duplicate device destination"));
        }
    }
    for entry in create::strings(&h["DeviceCgroupRules"])? {
        args.push(rule(&entry)?);
    }
    for v in array(&h["DeviceRequests"]) {
        request(args, v)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privileged_authority() {
        let request = json!({"Privileged":true});
        for rootless in [false, true] {
            let mut args = Vec::new();
            assert!(plan(&mut args, &request, true, rootless).is_err());
            assert!(args.is_empty());
            plan(&mut args, &request, false, rootless).unwrap();
            assert!(args.contains(&"--privileged".to_owned()));
            assert_eq!(
                args.contains(&"--security-opt=privileged-without-host-devices=true".to_owned()),
                rootless
            );
            for field in ["Devices", "DeviceRequests", "DeviceCgroupRules"] {
                let h = json!({(field):[{}]});
                assert!(plan(&mut vec![], &h, true, rootless).is_err());
                assert!(plan(&mut vec![], &h, false, true).is_err());
            }
        }
    }

    #[test]
    fn mapping_and_rule_grammar() {
        let mut v = json!({"PathOnHost":"/dev/null","PathInContainer":"/dev/sink","CgroupPermissions":"rw"});
        assert_eq!(mapping(&v).unwrap(), "--device=/dev/null:/dev/sink:rw");
        for bad in [
            "",
            "relative",
            "/dev/../sink",
            "/a:/b",
            "/a,/b",
            "/dev//sink",
            "/dev/",
        ] {
            v["PathInContainer"] = json!(bad);
            assert!(mapping(&v).is_err());
        }
        assert_eq!(rule("c 10:* rw").unwrap(), "--device-cgroup-rule=c 10:* rw");
        for bad in [
            "c 10:* rwr",
            "c 1:-1 r",
            "c 10:*",
            "b 8:* --privileged",
            "a 1:* rwm",
            "b 1:2 rx",
        ] {
            assert!(rule(bad).is_err());
        }
    }

    #[test]
    fn preserve_vendor_and_device_selection() {
        for (request_value, expected) in [
            (
                json!({"Driver":"cdi","DeviceIDs":["example.org/board=unit-7"]}),
                vec!["--device=example.org/board=unit-7"],
            ),
            (
                json!({"Driver":"nvidia","Count":2,"Capabilities":[["gpu"]]}),
                vec!["--device=nvidia.com/gpu=0", "--device=nvidia.com/gpu=1"],
            ),
            (
                json!({"Driver":"amd","Count":-1,"Capabilities":[["gpu"]]}),
                vec!["--device=amd.com/gpu=all"],
            ),
            (
                json!({"DeviceIDs":["1","GPU-abc"],"Capabilities":[["gpu"]]}),
                vec!["--gpus=device=1", "--gpus=device=GPU-abc"],
            ),
        ] {
            let mut args = Vec::new();
            request(&mut args, &request_value).unwrap();
            assert_eq!(args, expected);
        }
        for invalid in [
            json!({"Driver":"cdi","DeviceIDs":["/dev/null"]}),
            json!({"Driver":"cdi","DeviceIDs":["v/c=a,v/c=b"]}),
            json!({"Driver":"cdi","DeviceIDs":["v/c=a"],"Options":{"foo":"bar"}}),
            json!({"Count":-1,"DeviceIDs":["1"],"Capabilities":[["gpu"]]}),
            json!({"Count":-2,"Capabilities":[["gpu"]]}),
            json!({"Count":1,"Capabilities":[["compute"]]}),
            json!({"Count":1,"Driver":"unknown","Capabilities":[["gpu"]]}),
            json!({"DeviceIDs":["1,count=all"],"Capabilities":[["gpu"]]}),
        ] {
            assert!(request(&mut vec![], &invalid).is_err());
        }
    }
}
