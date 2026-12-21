//! Durable reservation primitives for the optional delivery worker.
use rusqlite::{Connection,TransactionBehavior,OptionalExtension,params};
use rand::{rngs::OsRng,RngCore};
use crate::{Err,err};
pub struct Reservation{pub queue_id:i64,pub token:String,pub expires_at:i64,pub destination_revision:i64,pub secret_version:i64}
pub fn init(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch("CREATE TABLE IF NOT EXISTS webhook_reservations(queue_id INTEGER PRIMARY KEY REFERENCES webhook_queue(id),token TEXT NOT NULL UNIQUE,expires_at INTEGER NOT NULL,destination_revision INTEGER NOT NULL,secret_version INTEGER NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP); CREATE TABLE IF NOT EXISTS webhook_reconciliations(id INTEGER PRIMARY KEY,queue_id INTEGER NOT NULL REFERENCES webhook_queue(id),attempt INTEGER NOT NULL,note TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,UNIQUE(queue_id,attempt));")
}
/// Expired reservations are intentionally not reclaimed automatically: a send may have occurred.
pub fn claim(c:&mut Connection,now:i64,allowed_url:&str)->rusqlite::Result<Option<Reservation>>{
 if now<=0||now>i64::MAX-120{return Ok(None)}
 let mut random=[0u8;32];if OsRng.try_fill_bytes(&mut random).is_err(){return Ok(None)}
 let token=random.iter().map(|b|format!("{b:02x}")).collect::<String>();
 let tx=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
 let row=tx.query_row("SELECT q.id,d.revision,k.version FROM webhook_queue q JOIN webhook_subscriptions s ON s.id=q.subscription_id JOIN webhook_destinations d ON d.subscription_id=s.id JOIN webhook_secrets k ON k.subscription_id=s.id LEFT JOIN webhook_reservations r ON r.queue_id=q.id LEFT JOIN webhook_attempts a ON a.id=(SELECT id FROM webhook_attempts WHERE queue_id=q.id ORDER BY attempt DESC LIMIT 1) WHERE q.status='Pending configuration' AND s.enabled=1 AND d.url=?2 AND r.queue_id IS NULL AND EXISTS(SELECT 1 FROM webhook_delivery_approvals g WHERE g.subscription_id=s.id AND g.company_id=s.company_id AND g.destination_revision=d.revision AND g.secret_version=k.version) AND EXISTS(SELECT 1 FROM integration_events e WHERE e.id=q.event_id AND e.event_type=s.event_type AND s.company_id=CASE e.event_type WHEN 'job.created' THEN (SELECT company_id FROM jobs WHERE id=e.entity_id) WHEN 'contract.created' THEN (SELECT company_id FROM contracts WHERE id=e.entity_id) WHEN 'submission.created' THEN (SELECT j.company_id FROM submissions a JOIN jobs j ON j.id=a.job_id WHERE a.id=e.entity_id) END) AND EXISTS(SELECT 1 FROM webhook_endpoint_proofs p WHERE p.subscription_id=s.id AND p.revision=d.revision AND p.verified_until>?1) AND (a.id IS NULL OR (a.result='Transient failure' AND a.attempt<5 AND a.next_at<=?1)) ORDER BY q.id LIMIT 1",params![now,allowed_url],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?))).optional()?;
 let Some((queue_id,destination_revision,secret_version))=row else{return Ok(None)};
 let expires_at=now+120;
 tx.execute("INSERT INTO webhook_reservations(queue_id,token,expires_at,destination_revision,secret_version) VALUES(?1,?2,?3,?4,?5)",params![queue_id,token,expires_at,destination_revision,secret_version])?;
 tx.commit()?;Ok(Some(Reservation{queue_id,token,expires_at,destination_revision,secret_version}))
}
/// Recheck immediately before a future send. This does not itself authorize network egress.
pub fn current(c:&Connection,r:&Reservation,now:i64)->rusqlite::Result<bool>{
 c.query_row("SELECT EXISTS(SELECT 1 FROM webhook_reservations r JOIN webhook_queue q ON q.id=r.queue_id JOIN webhook_subscriptions s ON s.id=q.subscription_id JOIN webhook_destinations d ON d.subscription_id=s.id JOIN webhook_secrets k ON k.subscription_id=s.id WHERE r.queue_id=?1 AND r.token=?2 AND r.expires_at>?3 AND q.status='Pending configuration' AND s.enabled=1 AND d.revision=r.destination_revision AND k.version=r.secret_version AND EXISTS(SELECT 1 FROM webhook_delivery_approvals g WHERE g.subscription_id=s.id AND g.company_id=s.company_id AND g.destination_revision=d.revision AND g.secret_version=k.version) AND EXISTS(SELECT 1 FROM integration_events e WHERE e.id=q.event_id AND e.event_type=s.event_type AND s.company_id=CASE e.event_type WHEN 'job.created' THEN (SELECT company_id FROM jobs WHERE id=e.entity_id) WHEN 'contract.created' THEN (SELECT company_id FROM contracts WHERE id=e.entity_id) WHEN 'submission.created' THEN (SELECT j.company_id FROM submissions a JOIN jobs j ON j.id=a.job_id WHERE a.id=e.entity_id) END) AND EXISTS(SELECT 1 FROM webhook_endpoint_proofs p WHERE p.subscription_id=s.id AND p.revision=d.revision AND p.verified_until>?3))",params![r.queue_id,r.token,now],|r|r.get(0))
}

pub fn complete(c:&mut Connection,r:&Reservation,result:&str,status:Option<i64>,now:i64)->rusqlite::Result<bool>{
 if now<=0||now>i64::MAX-1800||!matches!(result,"Delivered"|"Transient failure"|"Permanent failure"|"Uncertain")||status.map(|v|!(100..=599).contains(&v)).unwrap_or(false)|| (result=="Delivered"&&!status.map(|v|(200..=299).contains(&v)).unwrap_or(false)){return Ok(false)}
 let tx=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
 let owned:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM webhook_reservations WHERE queue_id=?1 AND token=?2 AND expires_at>?3 AND destination_revision=?4 AND secret_version=?5)",params![r.queue_id,r.token,now,r.destination_revision,r.secret_version],|v|v.get(0))?;
 if !owned{return Ok(false)}
 let n:i64=tx.query_row("SELECT COALESCE(MAX(attempt),0)+1 FROM webhook_attempts WHERE queue_id=?1",params![r.queue_id],|v|v.get(0))?;
 if !(1..=5).contains(&n){return Ok(false)}
 let next=if result=="Transient failure"{crate::webhook_retries::delay(n).map(|d|now+d)}else{None};
 tx.execute("INSERT INTO webhook_attempts(queue_id,attempt,result,http_status,next_at) VALUES(?1,?2,?3,?4,?5)",params![r.queue_id,n,result,status,next])?;
 if tx.execute("DELETE FROM webhook_reservations WHERE queue_id=?1 AND token=?2",params![r.queue_id,r.token])?!=1{return Ok(false)}
 tx.commit()?;Ok(true)
}
/// Expired claims are closed as uncertain, never automatically retried.
pub fn reconcile(c:&mut Connection,id:i64,now:i64,note:&str)->rusqlite::Result<bool>{
 if id<=0||now<=0||!crate::valid(note,500){return Ok(false)}
 let tx=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
 let expired:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM webhook_reservations WHERE queue_id=?1 AND expires_at<=?2)",params![id,now],|r|r.get(0))?;
 if !expired{return Ok(false)}
 let n:i64=tx.query_row("SELECT COALESCE(MAX(attempt),0)+1 FROM webhook_attempts WHERE queue_id=?1",params![id],|r|r.get(0))?;
 if !(1..=5).contains(&n){return Ok(false)}
 tx.execute("INSERT INTO webhook_attempts(queue_id,attempt,result) VALUES(?1,?2,'Uncertain')",params![id,n])?;
 tx.execute("INSERT INTO webhook_reconciliations(queue_id,attempt,note) VALUES(?1,?2,?3)",params![id,n,note.trim()])?;
 if tx.execute("DELETE FROM webhook_reservations WHERE queue_id=?1",params![id])?!=1{return Ok(false)}
 tx.commit()?;Ok(true)
}
#[derive(serde::Deserialize)]pub struct Reconcile{ id:i64,note:String }
pub async fn reconcile_form(axum::extract::State(db):axum::extract::State<crate::Db>,axum::Form(f):axum::Form<Reconcile>)->Result<axum::response::Redirect,Err>{
 let mut c=db.lock().map_err(|_|crate::bad())?;
 if !reconcile(&mut c,f.id,chrono::Utc::now().timestamp(),&f.note).map_err(err)?{return Err(crate::bad())}
 Ok(axum::response::Redirect::to("/#webhook-subscriptions"))
}

pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
 h.push_str(r#"<h3>Delivery reservations</h3><p>Internal worker reservation records. Expired reservations require reconciliation; automatic reclaim is disabled. Configuration changes prevent new sends but may not stop a request already dispatched.</p><div class="tablewrap"><table><tr><th>Queue ID</th><th>Destination revision</th><th>Key version</th><th>Expires UTC</th><th>Status</th></tr>"#);
 h.push_str(&crate::rows(c,"SELECT CAST(queue_id AS TEXT),CAST(destination_revision AS TEXT),CAST(secret_version AS TEXT),datetime(expires_at,'unixepoch'),CASE WHEN expires_at<=CAST(strftime('%s','now') AS INTEGER) THEN 'Reconciliation required' ELSE 'Reserved' END FROM webhook_reservations ORDER BY queue_id DESC LIMIT 200").map_err(err)?.join(""));h.push_str(r#"</table></div><form method="post" action="/webhook-reconcile"><label>Expired queue ID <input name="id" type="number" min="1" required></label><label>Reconciliation note <input name="note" maxlength="500" required></label><button>Close as uncertain (no retry)</button></form><div class="tablewrap"><table><tr><th>Queue</th><th>Attempt</th><th>Note</th><th>UTC</th></tr>"#);h.push_str(&crate::rows(c,"SELECT CAST(queue_id AS TEXT),CAST(attempt AS TEXT),note,created_at FROM webhook_reconciliations ORDER BY id DESC LIMIT 100").map_err(err)?.join(""));h.push_str("</table></div>");Ok(())
}
#[cfg(test)]mod tests{use super::*;#[test]fn exclusive_claim_and_revision_gate(){
 let mut c=Connection::open_in_memory().unwrap();crate::init(&c).unwrap();crate::integration_events::init(&c).unwrap();crate::webhook_subscriptions::init(&c).unwrap();crate::webhook_vault::init(&c).unwrap();crate::webhook_retries::init(&c).unwrap();crate::webhook_destinations::init(&c).unwrap();init(&c).unwrap();crate::webhook_worker::init(&c).unwrap();
 c.execute_batch("INSERT INTO companies(id,name,kind) VALUES(1,'Test','Broker'); INSERT INTO webhook_subscriptions(id,company_id,label,event_type) VALUES(1,1,'Test','job.created'); INSERT INTO jobs(company_id,title,state,model) VALUES(1,'Test','GA','W-2'); INSERT INTO webhook_destinations(subscription_id,url,revision) VALUES(1,'https://hooks.example.com/events',1); INSERT INTO webhook_secrets(subscription_id,version,nonce,ciphertext) VALUES(1,1,zeroblob(12),zeroblob(48));").unwrap();
 assert!(claim(&mut c,999,"https://hooks.example.com/events").unwrap().is_none());c.execute("INSERT INTO webhook_endpoint_proofs(subscription_id,revision,token,issued_at,expires_at,verified_until) VALUES(1,1,lower(hex(zeroblob(32))),900,1800,2000)",[]).unwrap();assert!(claim(&mut c,1000,"https://hooks.example.com/events").unwrap().is_none());c.execute("INSERT INTO webhook_delivery_approvals VALUES(1,1,1,1,999)",[]).unwrap();assert!(claim(&mut c,1000,"https://other.example.com/events").unwrap().is_none());let r=claim(&mut c,1000,"https://hooks.example.com/events").unwrap().unwrap();assert!(current(&c,&r,1001).unwrap());assert!(claim(&mut c,1001,"https://hooks.example.com/events").unwrap().is_none());assert!(claim(&mut c,1200,"https://hooks.example.com/events").unwrap().is_none());assert!(!current(&c,&r,1120).unwrap());c.execute("UPDATE webhook_destinations SET revision=2",[]).unwrap();assert!(!current(&c,&r,1001).unwrap());assert!(!complete(&mut c,&r,"Delivered",Some(200),1120).unwrap());assert!(!reconcile(&mut c,1,1119,"review").unwrap());assert!(reconcile(&mut c,1,1120,"Outcome unknown").unwrap());assert!(claim(&mut c,1200,"https://hooks.example.com/events").unwrap().is_none());
}}
