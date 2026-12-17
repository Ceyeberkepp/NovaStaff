//! Durable reservation primitives; no network worker is enabled.
use rusqlite::{Connection,TransactionBehavior,OptionalExtension,params};
use rand::{rngs::OsRng,RngCore};
use crate::{Err,err};
pub struct Reservation{pub queue_id:i64,pub token:String,pub expires_at:i64,pub destination_revision:i64,pub secret_version:i64}
pub fn init(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch("CREATE TABLE IF NOT EXISTS webhook_reservations(queue_id INTEGER PRIMARY KEY REFERENCES webhook_queue(id),token TEXT NOT NULL UNIQUE,expires_at INTEGER NOT NULL,destination_revision INTEGER NOT NULL,secret_version INTEGER NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);")
}
/// Expired reservations are intentionally not reclaimed automatically: a send may have occurred.
pub fn claim(c:&mut Connection,now:i64)->rusqlite::Result<Option<Reservation>>{
 if now<=0||now>i64::MAX-120{return Ok(None)}
 let mut random=[0u8;32];if OsRng.try_fill_bytes(&mut random).is_err(){return Ok(None)}
 let token=random.iter().map(|b|format!("{b:02x}")).collect::<String>();
 let tx=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
 let row=tx.query_row("SELECT q.id,d.revision,k.version FROM webhook_queue q JOIN webhook_subscriptions s ON s.id=q.subscription_id JOIN webhook_destinations d ON d.subscription_id=s.id JOIN webhook_secrets k ON k.subscription_id=s.id LEFT JOIN webhook_reservations r ON r.queue_id=q.id LEFT JOIN webhook_attempts a ON a.id=(SELECT id FROM webhook_attempts WHERE queue_id=q.id ORDER BY attempt DESC LIMIT 1) WHERE q.status='Pending configuration' AND s.enabled=1 AND r.queue_id IS NULL AND (a.id IS NULL OR (a.result='Transient failure' AND a.attempt<5 AND a.next_at<=?1)) ORDER BY q.id LIMIT 1",params![now],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?))).optional()?;
 let Some((queue_id,destination_revision,secret_version))=row else{return Ok(None)};
 let expires_at=now+120;
 tx.execute("INSERT INTO webhook_reservations(queue_id,token,expires_at,destination_revision,secret_version) VALUES(?1,?2,?3,?4,?5)",params![queue_id,token,expires_at,destination_revision,secret_version])?;
 tx.commit()?;Ok(Some(Reservation{queue_id,token,expires_at,destination_revision,secret_version}))
}
/// Recheck immediately before a future send. This does not itself authorize network egress.
pub fn current(c:&Connection,r:&Reservation,now:i64)->rusqlite::Result<bool>{
 c.query_row("SELECT EXISTS(SELECT 1 FROM webhook_reservations r JOIN webhook_queue q ON q.id=r.queue_id JOIN webhook_subscriptions s ON s.id=q.subscription_id JOIN webhook_destinations d ON d.subscription_id=s.id JOIN webhook_secrets k ON k.subscription_id=s.id WHERE r.queue_id=?1 AND r.token=?2 AND r.expires_at>?3 AND q.status='Pending configuration' AND s.enabled=1 AND d.revision=r.destination_revision AND k.version=r.secret_version)",params![r.queue_id,r.token,now],|r|r.get(0))
}
pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
 h.push_str(r#"<h3>Delivery reservations</h3><p>Internal worker reservation records. Expired reservations require reconciliation; automatic reclaim is disabled. No outbound worker is running.</p><div class="tablewrap"><table><tr><th>Queue ID</th><th>Destination revision</th><th>Key version</th><th>Expires UTC</th><th>Status</th></tr>"#);
 h.push_str(&crate::rows(c,"SELECT CAST(queue_id AS TEXT),CAST(destination_revision AS TEXT),CAST(secret_version AS TEXT),datetime(expires_at,'unixepoch'),CASE WHEN expires_at<=CAST(strftime('%s','now') AS INTEGER) THEN 'Reconciliation required' ELSE 'Reserved' END FROM webhook_reservations ORDER BY queue_id DESC LIMIT 200").map_err(err)?.join(""));h.push_str("</table></div>");Ok(())
}
#[cfg(test)]mod tests{use super::*;#[test]fn exclusive_claim_and_revision_gate(){
 let mut c=Connection::open_in_memory().unwrap();crate::init(&c).unwrap();crate::integration_events::init(&c).unwrap();crate::webhook_subscriptions::init(&c).unwrap();crate::webhook_vault::init(&c).unwrap();crate::webhook_retries::init(&c).unwrap();crate::webhook_destinations::init(&c).unwrap();init(&c).unwrap();
 c.execute_batch("INSERT INTO companies(id,name,kind) VALUES(1,'Test','Broker'); INSERT INTO webhook_subscriptions(id,company_id,label,event_type) VALUES(1,1,'Test','job.created'); INSERT INTO jobs(company_id,title,state,model) VALUES(1,'Test','GA','W-2'); INSERT INTO webhook_destinations(subscription_id,url,revision) VALUES(1,'https://hooks.example.com/events',1); INSERT INTO webhook_secrets(subscription_id,version,nonce,ciphertext) VALUES(1,1,zeroblob(12),zeroblob(48));").unwrap();
 let r=claim(&mut c,1000).unwrap().unwrap();assert!(current(&c,&r,1001).unwrap());assert!(claim(&mut c,1001).unwrap().is_none());assert!(claim(&mut c,1200).unwrap().is_none());assert!(!current(&c,&r,1120).unwrap());c.execute("UPDATE webhook_destinations SET revision=2",[]).unwrap();assert!(!current(&c,&r,1001).unwrap());
}}
