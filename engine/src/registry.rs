//! One private Docker config per request. Never inherit the service account's
//! credentials or let a client choose helper programs via a supplied config.
use super::*;
use base64::prelude::{Engine as _, BASE64_STANDARD, BASE64_URL_SAFE, BASE64_URL_SAFE_NO_PAD};
use std::process::Stdio;
use tokio::io::AsyncWriteExt;

fn scratch(e: &Engine) -> Result<tempfile::TempDir> {
    let root = std::env::var_os("RUNTIME_DIRECTORY")
        .map(PathBuf::from)
        .unwrap_or_else(|| e.opt.socket.parent().unwrap().to_owned());
    Ok(tempfile::Builder::new().prefix("auth-").tempdir_in(root)?)
}

fn host(server: &str) -> Result<&str> {
    let s = server
        .strip_prefix("https://")
        .or_else(|| server.strip_prefix("http://"))
        .unwrap_or(server);
    let s = s.trim_end_matches('/');
    if matches!(
        s,
        "docker.io" | "index.docker.io" | "index.docker.io/v1" | "registry-1.docker.io"
    ) {
        return Ok("docker.io");
    }
    if s.starts_with('-')
        || s.is_empty()
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b))
    {
        return Err(bad("invalid registry server"));
    }
    Ok(s)
}

fn config(image: &str, header: &[u8]) -> Result<Value> {
    let mut auths = json!({});
    if !header.is_empty() {
        let decoded = BASE64_URL_SAFE
            .decode(header)
            .or_else(|_| BASE64_URL_SAFE_NO_PAD.decode(header))
            .map_err(|_| bad("invalid registry credentials"))?;
        let auth: Value =
            serde_json::from_slice(&decoded).map_err(|_| bad("invalid registry credentials"))?;
        if !auth.is_object() {
            return Err(bad("expected registry credentials object"));
        }
        let target = image
            .split_once('/')
            .map(|(first, _)| first)
            .filter(|s| {
                *s == "localhost"
                    || s.contains(['.', ':'])
                    || s.chars().any(|c| c.is_ascii_uppercase())
            })
            .unwrap_or("docker.io");
        let target = host(target)?;
        let server = string(&auth["serveraddress"]);
        if !server.is_empty() && !host(server)?.eq_ignore_ascii_case(target) {
            return Err(bad("registry credentials do not match image host"));
        }
        let key = if target == "docker.io" {
            "https://index.docker.io/v1/"
        } else {
            target
        };
        let user = string(&auth["username"]);
        let pass = string(&auth["password"]);
        let token = string(&auth["identitytoken"]);
        if !string(&auth["registrytoken"]).is_empty() {
            return Err(unsupported("registry bearer token"));
        }
        if !token.is_empty() {
            auths[key] = json!({"identitytoken":token});
        } else if !user.is_empty() || !pass.is_empty() {
            if user.contains(':') {
                return Err(bad("invalid registry username"));
            }
            auths[key] = json!({"auth":BASE64_STANDARD.encode(format!("{user}:{pass}"))});
        } else if let Some(encoded) = auth["auth"].as_str().filter(|s| !s.is_empty()) {
            BASE64_STANDARD
                .decode(encoded)
                .map_err(|_| bad("invalid registry credentials"))?;
            auths[key] = json!({"auth":encoded});
        }
    }
    Ok(json!({"auths":auths}))
}

pub async fn transfer(
    e: &Engine,
    headers: &axum::http::HeaderMap,
    image: &str,
    args: &[&str],
) -> Result<()> {
    let header = headers
        .get("x-registry-auth")
        .map(|v| v.as_bytes())
        .unwrap_or_default();
    let conf = config(image, header)?;
    let dir = scratch(e)?;
    fs::write(dir.path().join("config.json"), conf.to_string())?;
    let output = e
        .command()
        .env("DOCKER_CONFIG", dir.path())
        .args(args)
        .output()
        .await?;
    if !output.status.success() {
        let text = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
        if [
            "unauthorized",
            "denied",
            "401",
            "no basic auth credentials",
            "authorization failed",
        ]
        .iter()
        .any(|k| text.contains(k))
        {
            return Err(Error(
                StatusCode::UNAUTHORIZED,
                "registry authentication required".into(),
            ));
        }
        let Error(code, _) = adapter::backend_error(&output);
        return Err(Error(code, "registry transfer failed".into()));
    }
    Ok(())
}

pub async fn login(e: &Engine, v: Value) -> Result<Response> {
    let user = string(&v["username"]);
    let pass = string(&v["password"]);
    let server = match string(&v["serveraddress"]) {
        "" => "docker.io",
        s => host(s)?,
    };
    if user.is_empty()
        || pass.is_empty()
        || user.contains([':', '\0'])
        || pass.contains(['\n', '\r', '\0'])
    {
        return Err(bad("expected registry username and password"));
    }
    let dir = scratch(e)?;
    let mut child = e
        .command()
        .env("DOCKER_CONFIG", dir.path())
        .args([
            "login",
            "--username",
            user,
            "--password-stdin",
            "--",
            server,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(pass.as_bytes())
        .await?;
    if !child.wait().await?.success() {
        return Err(Error(
            StatusCode::UNAUTHORIZED,
            "registry login failed".into(),
        ));
    }
    Ok(ok(json!({"Status":"Login Succeeded","IdentityToken":""})))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn credentials_are_bound_to_one_registry() {
        let header=BASE64_URL_SAFE.encode(json!({"username":"alice","password":"a:b","serveraddress":"localhost:5000","credsStore":"unexpected"}).to_string());
        let cfg = config("localhost:5000/app", header.as_bytes()).unwrap();
        assert_eq!(
            cfg,
            json!({"auths":{"localhost:5000":{"auth":BASE64_STANDARD.encode("alice:a:b")}}})
        );
        for name in [
            "localhost:5001/app",
            "team/app",
            "app",
            "localhost:5000.evil/app",
        ] {
            assert!(config(name, header.as_bytes()).is_err())
        }
        assert!(config("app", b"not base64").is_err());
        assert_eq!(config("app", b"").unwrap(), json!({"auths":{}}));
    }
}
