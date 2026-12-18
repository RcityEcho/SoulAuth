//! Node-scoped private ingress for OS verified OneSoul originals. Reuses the
//! sole canonical binding Writer; no public HTTP or Human authentication route.
use super::{canonical_node, database::Database};
use crate::models::identity_binding::CanonicalSource;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;
use std::{os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt}, path::PathBuf, sync::Arc};
use tokio::{io::{AsyncBufReadExt, AsyncWriteExt, BufReader}, net::UnixListener, sync::watch};

const CONTRACT: &str = "soulauth.canonical-node-registration.v2";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config { contract: String, socket_path: PathBuf, peer_uid: u32, node_ref: String, credential_file: PathBuf }
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request { contract: String, operation: String, soul_id: String, source: CanonicalSource, verified_at_ms: i64, proof: String }

pub struct CanonicalNodeV2Ingress { listener: UnixListener, config: Config, key: Vec<u8> }
impl CanonicalNodeV2Ingress {
    pub fn configured() -> anyhow::Result<Option<Self>> {
        let Some(path) = std::env::var_os("SOULAUTH_CANONICAL_NODE_V2_CONFIG") else { return Ok(None); };
        let metadata = std::fs::symlink_metadata(&path)?;
        anyhow::ensure!(metadata.is_file() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0, "canonical v2 configuration ownership");
        let config: Config = serde_json::from_slice(&std::fs::read(path)?)?;
        anyhow::ensure!(config.contract == CONTRACT && !config.node_ref.trim().is_empty() && config.socket_path.is_absolute() && config.credential_file.is_absolute(), "canonical v2 configuration scope");
        let credential = std::fs::symlink_metadata(&config.credential_file)?;
        anyhow::ensure!(credential.is_file() && credential.uid() == 0 && credential.mode() & 0o077 == 0, "canonical v2 private credential ownership");
        let key = std::fs::read(&config.credential_file)?;
        anyhow::ensure!((32..=4096).contains(&key.len()), "canonical v2 credential length");
        let parent = std::fs::symlink_metadata(config.socket_path.parent().ok_or_else(|| anyhow::anyhow!("canonical v2 socket parent"))?)?;
        anyhow::ensure!(parent.is_dir() && parent.uid() == metadata.uid() && parent.mode() & 0o022 == 0, "canonical v2 socket directory ownership");
        match std::fs::symlink_metadata(&config.socket_path) {
            Ok(meta) => {
                anyhow::ensure!(meta.file_type().is_socket() && meta.uid() == parent.uid(), "canonical v2 existing socket ownership");
                anyhow::ensure!(std::os::unix::net::UnixStream::connect(&config.socket_path).is_err(), "canonical v2 listener already active");
                std::fs::remove_file(&config.socket_path)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
            Err(e) => return Err(e.into()),
        }
        let listener = UnixListener::bind(&config.socket_path)?;
        std::fs::set_permissions(&config.socket_path, std::fs::Permissions::from_mode(0o660))?;
        Ok(Some(Self { listener, config, key }))
    }
    pub async fn run(self, db: Arc<Database>, mut stop: watch::Receiver<bool>) -> anyhow::Result<()> {
        loop {
            let (stream, _) = tokio::select! { _ = stop.changed() => return Ok(()), value = self.listener.accept() => value? };
            if stream.peer_cred()?.uid() != self.config.peer_uid { continue; }
            let _ = tokio::time::timeout(std::time::Duration::from_secs(10), async {
                let mut reader = BufReader::new(stream); let mut frame = Vec::new();
                loop {
                    let bytes = reader.fill_buf().await?;
                    anyhow::ensure!(!bytes.is_empty(), "canonical v2 incomplete frame");
                    let size = bytes.iter().position(|b| *b == b'\n').map_or(bytes.len(), |n| n+1);
                    anyhow::ensure!(frame.len()+size <= 16_384, "canonical v2 frame limit");
                    let done = bytes[size-1] == b'\n'; frame.extend_from_slice(&bytes[..size]); reader.consume(size);
                    if done { break; }
                }
                let request: Request = serde_json::from_slice(&frame)?;
                validate(&self.config.node_ref, &self.key, &request, chrono::Utc::now().timestamp_millis())?;
                let original = canonical_node::Request { soul_id: request.soul_id.clone(), source: request.source, verified_at_ms: request.verified_at_ms };
                let found = match request.operation.as_str() {
                    "read" => canonical_node::read_registered(&db, &original).await?,
                    "register" => Some(canonical_node::register(&db, &original).await?),
                    _ => unreachable!(),
                };
                let value = match found { Some(reply) => serde_json::to_value(reply)?, None => serde_json::json!({"status":"absent","soul_id":request.soul_id}) };
                let mut reply = serde_json::to_vec(&value)?; reply.push(b'\n');
                reader.get_mut().write_all(&reply).await?; reader.get_mut().shutdown().await?;
                Ok::<(), anyhow::Error>(())
            }).await;
        }
    }
}
fn validate(node: &str, key: &[u8], request: &Request, now: i64) -> anyhow::Result<()> {
    anyhow::ensure!(request.contract == CONTRACT && matches!(request.operation.as_str(), "read"|"register")
        && request.source.node_ref == node && !request.soul_id.trim().is_empty() && !request.source.ai_actor_ref.trim().is_empty()
        && request.source.genesis_body_sha256.len() == 64 && request.source.genesis_body_sha256.bytes().all(|b| b.is_ascii_hexdigit())
        && now.abs_diff(request.verified_at_ms) <= 30_000 && request.proof.len() == 64, "canonical v2 scope or freshness");
    let proof: Vec<u8> = request.proof.as_bytes().chunks_exact(2).map(|pair| {
        std::str::from_utf8(pair).ok().and_then(|s| u8::from_str_radix(s,16).ok()).ok_or_else(|| anyhow::anyhow!("canonical v2 invalid proof"))
    }).collect::<anyhow::Result<_>>()?;
    let body = serde_json::to_vec(&(CONTRACT, &request.operation, node, &request.soul_id, &request.source.ai_actor_ref, &request.source.genesis_body_sha256, request.verified_at_ms))?;
    let mut mac = Hmac::<Sha256>::new_from_slice(key)?; mac.update(&body);
    mac.verify_slice(&proof).map_err(|_| anyhow::anyhow!("canonical v2 proof refused"))?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn node_scope_accepts_independent_verified_births_and_refuses_tampering() {
        let key = [7u8;32];
        for soul in ["soul-first", "soul-second"] {
            let mut r = Request { contract:CONTRACT.into(),operation:"register".into(),soul_id:soul.into(),source:CanonicalSource{node_ref:"node-own".into(),ai_actor_ref:format!("actor-{soul}"),genesis_body_sha256:"a".repeat(64)},verified_at_ms:100_000,proof:String::new() };
            let body=serde_json::to_vec(&(CONTRACT,&r.operation,&r.source.node_ref,&r.soul_id,&r.source.ai_actor_ref,&r.source.genesis_body_sha256,r.verified_at_ms)).unwrap();
            let mut mac=Hmac::<Sha256>::new_from_slice(&key).unwrap(); mac.update(&body); r.proof=mac.finalize().into_bytes().iter().map(|b|format!("{b:02x}")).collect();
            assert!(validate("node-own",&key,&r,100_000).is_ok());
            assert!(validate("node-foreign",&key,&r,100_000).is_err());
            assert!(validate("node-own",&[8u8;32],&r,100_000).is_err());
            assert!(validate("node-own",&key,&r,130_001).is_err());
            for field in ["soul", "actor", "digest", "operation"] {
                let mut changed=r.clone(); match field {"soul"=>changed.soul_id.push('x'),"actor"=>changed.source.ai_actor_ref.push('x'),"digest"=>changed.source.genesis_body_sha256="b".repeat(64),_=>changed.operation="read".into()};
                assert!(validate("node-own",&key,&changed,100_000).is_err());
            }
        }
    }
}
