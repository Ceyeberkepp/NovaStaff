use aes_gcm::{Aes256Gcm,Nonce,aead::{Aead,KeyInit,Payload}};
use hmac::{Hmac,Mac};use sha2::Sha256;use rand::{rngs::OsRng,RngCore};
use rusqlite::{Connection,params};use axum::{extract::{State,Form},response::Html};use serde::Deserialize;
use crate::{Db,Err,bad,err};
use std::sync::OnceLock;
static KEY:OnceLock<[u8;32]>=OnceLock::new();
pub fn configure(master:&[u8;32])->Result<(),Box<dyn std::error::Error>>{
 let mut h=<Hmac<Sha256> as Mac>::new_from_slice(master).map_err(|_|"Invalid master key")?;
 h.update(b"novastaff/webhook-vault/v1");let key:[u8;32]=h.finalize().into_bytes().into();
 KEY.set(key).map_err(|_|"Webhook vault already configured")?;Ok(())
}
pub fn init(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch("CREATE TABLE IF NOT EXISTS webhook_secrets(subscription_id INTEGER PRIMARY KEY REFERENCES webhook_subscriptions(id),version INTEGER NOT NULL CHECK(version>0),nonce BLOB NOT NULL CHECK(length(nonce)=12),ciphertext BLOB NOT NULL CHECK(length(ciphertext)=48),updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);")
}
fn aad(id:i64,version:i64)->Vec<u8>{format!("novastaff/webhook-secret/v1/{id}/{version}").into_bytes()}
fn seal(key:&[u8;32],id:i64,version:i64,secret:&[u8;32])->Option<([u8;12],Vec<u8>)>{
 let cipher=Aes256Gcm::new_from_slice(key).ok()?;let mut nonce=[0u8;12];OsRng.try_fill_bytes(&mut nonce).ok()?;
 let ciphertext=cipher.encrypt(Nonce::from_slice(&nonce),Payload{msg:secret,aad:&aad(id,version)}).ok()?;Some((nonce,ciphertext))
}
fn open(key:&[u8;32],id:i64,version:i64,nonce:&[u8],ciphertext:&[u8])->Option<[u8;32]>{
 if nonce.len()!=12||ciphertext.len()!=48{return None}
 let cipher=Aes256Gcm::new_from_slice(key).ok()?;
 cipher.decrypt(Nonce::from_slice(nonce),Payload{msg:ciphertext,aad:&aad(id,version)}).ok()?.try_into().ok()
}
pub fn load(c:&Connection,id:i64)->Option<(i64,[u8;32])>{
 let (v,n,b):(i64,Vec<u8>,Vec<u8>)=c.query_row("SELECT k.version,k.nonce,k.ciphertext FROM webhook_secrets k JOIN webhook_subscriptions s ON s.id=k.subscription_id WHERE s.id=?1 AND s.enabled=1",params![id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).ok()?;
 Some((v,open(KEY.get()?,id,v,&n,&b)?))
}
#[derive(Deserialize)]pub struct Rotate{id:i64}
pub async fn rotate(State(db):State<Db>,Form(f):Form<Rotate>)->Result<Html<String>,Err>{
 if f.id<=0{return Err(bad())}
 let key=KEY.get().ok_or_else(bad)?;
 let secret=crate::webhook_signing::new_secret().map_err(|_|bad())?;
 let mut c=db.lock().map_err(|_|bad())?;let tx=c.transaction().map_err(err)?;
 let enabled:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM webhook_subscriptions WHERE id=?1 AND enabled=1)",params![f.id],|r|r.get(0)).map_err(err)?;
 if !enabled{return Err(bad())}
 let version:i64=tx.query_row("SELECT COALESCE(MAX(version),0)+1 FROM webhook_secrets WHERE subscription_id=?1",params![f.id],|r|r.get(0)).map_err(err)?;
 let(n,b)=seal(key,f.id,version,&secret).ok_or_else(bad)?;
 tx.execute("INSERT INTO webhook_secrets(subscription_id,version,nonce,ciphertext) VALUES(?1,?2,?3,?4) ON CONFLICT(subscription_id) DO UPDATE SET version=excluded.version,nonce=excluded.nonce,ciphertext=excluded.ciphertext,updated_at=CURRENT_TIMESTAMP",params![f.id,version,&n[..],b]).map_err(err)?;
 tx.commit().map_err(err)?;
 let hex=secret.iter().map(|b|format!("{b:02x}")).collect::<String>();
 Ok(Html(format!("<!doctype html><html><head><meta charset='utf-8'><title>Webhook signing secret</title></head><body><h1>Copy signing secret now</h1><p>Version {version}. Decode this hexadecimal string to 32 raw bytes. Previous secret is replaced immediately. Changing the key invalidates delivery approval until reauthorized.</p><pre>{hex}</pre><a href='/#webhook-subscriptions'>Return</a></body></html>")))
}
#[cfg(test)]mod tests{use super::*;#[test]fn encrypted_binding(){let key=[1;32];let secret=[2;32];let(n,mut b)=seal(&key,4,1,&secret).unwrap();assert_eq!(open(&key,4,1,&n,&b),Some(secret));assert!(open(&key,5,1,&n,&b).is_none());assert!(open(&key,4,2,&n,&b).is_none());assert!(open(&[3;32],4,1,&n,&b).is_none());b[0]^=1;assert!(open(&key,4,1,&n,&b).is_none());}}
