//! Explicit endpoint-control proof. No proof is inferred from entering a URL.
use axum::{extract::{State,Form},response::Redirect};
use rand::{rngs::OsRng,RngCore};
use rusqlite::{Connection,OptionalExtension,TransactionBehavior,params};
use serde::Deserialize;
use crate::{Db,Err,bad,err};

const CHALLENGE_TTL:i64=900;
const PROOF_TTL:i64=604800;
const ATTEMPT_INTERVAL:i64=30;

pub fn init(c:&Connection)->rusqlite::Result<()> {
    c.execute_batch("CREATE TABLE IF NOT EXISTS webhook_endpoint_proofs(
      subscription_id INTEGER PRIMARY KEY REFERENCES webhook_subscriptions(id),
      revision INTEGER NOT NULL CHECK(revision>0),
      token TEXT NOT NULL CHECK(length(token)=64),
      issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 5),
      last_attempt INTEGER,
      verified_until INTEGER
    );")
}

fn issue(c:&mut Connection,id:i64,now:i64)->rusqlite::Result<bool>{
    if id<=0 || now<=0 || now>i64::MAX-PROOF_TTL{return Ok(false)}
    let mut bytes=[0u8;32];
    if OsRng.try_fill_bytes(&mut bytes).is_err(){return Ok(false)}
    let token=bytes.iter().map(|v|format!("{v:02x}")).collect::<String>();
    let tx=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let revision=tx.query_row("SELECT d.revision FROM webhook_destinations d JOIN webhook_subscriptions s ON s.id=d.subscription_id WHERE s.id=?1 AND s.enabled=1",params![id],|r|r.get::<_,i64>(0)).optional()?;
    let Some(revision)=revision else{return Ok(false)};
    let n=tx.execute("INSERT INTO webhook_endpoint_proofs(subscription_id,revision,token,issued_at,expires_at) VALUES(?1,?2,?3,?4,?5)
       ON CONFLICT(subscription_id) DO UPDATE SET revision=excluded.revision,token=excluded.token,
       issued_at=excluded.issued_at,expires_at=excluded.expires_at,attempts=0,last_attempt=NULL,verified_until=NULL
       WHERE webhook_endpoint_proofs.issued_at<=?4-60",params![id,revision,token,now,now+CHALLENGE_TTL])?;
    tx.commit()?;Ok(n==1)
}

#[derive(Clone)]
struct Probe { id:i64, revision:i64, token:String, url:String, attempt:i64 }

fn reserve(c:&mut Connection,id:i64,now:i64)->rusqlite::Result<Option<Probe>>{
    let tx=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let row=tx.query_row("SELECT p.revision,p.token,d.url,p.attempts FROM webhook_endpoint_proofs p
      JOIN webhook_destinations d ON d.subscription_id=p.subscription_id AND d.revision=p.revision
      JOIN webhook_subscriptions s ON s.id=p.subscription_id AND s.enabled=1
      WHERE p.subscription_id=?1 AND p.expires_at>?2 AND p.verified_until IS NULL AND p.attempts<5
      AND (p.last_attempt IS NULL OR p.last_attempt<=?2-?3)",
      params![id,now,ATTEMPT_INTERVAL],|r|Ok(Probe{id,revision:r.get(0)?,token:r.get(1)?,url:r.get(2)?,attempt:r.get::<_,i64>(3)?+1})).optional()?;
    let Some(p)=row else{return Ok(None)};
    tx.execute("UPDATE webhook_endpoint_proofs SET attempts=?2,last_attempt=?3 WHERE subscription_id=?1",params![id,p.attempt,now])?;
    tx.commit()?;Ok(Some(p))
}

fn pending(c:&Connection,p:&Probe,now:i64)->rusqlite::Result<bool>{
    c.query_row("SELECT EXISTS(SELECT 1 FROM webhook_endpoint_proofs p JOIN webhook_destinations d ON d.subscription_id=p.subscription_id AND d.revision=p.revision
      JOIN webhook_subscriptions s ON s.id=p.subscription_id AND s.enabled=1
      WHERE p.subscription_id=?1 AND p.revision=?2 AND p.token=?3 AND p.attempts=?4 AND d.url=?5 AND p.expires_at>?6 AND p.verified_until IS NULL)",
      params![p.id,p.revision,p.token,p.attempt,p.url,now],|r|r.get(0))
}

fn accept(c:&mut Connection,p:&Probe,now:i64)->rusqlite::Result<bool>{
    if now<=0||now>i64::MAX-PROOF_TTL{return Ok(false)}
    let tx=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !pending(&tx,p,now)?{return Ok(false)}
    let n=tx.execute("UPDATE webhook_endpoint_proofs SET verified_until=?2 WHERE subscription_id=?1",params![p.id,now+PROOF_TTL])?;
    tx.commit()?;Ok(n==1)
}

pub fn verified(c:&Connection,id:i64,revision:i64,now:i64)->rusqlite::Result<bool>{
    c.query_row("SELECT EXISTS(SELECT 1 FROM webhook_endpoint_proofs p JOIN webhook_destinations d ON d.subscription_id=p.subscription_id AND d.revision=p.revision
       JOIN webhook_subscriptions s ON s.id=p.subscription_id AND s.enabled=1
       WHERE p.subscription_id=?1 AND p.revision=?2 AND p.verified_until>?3)",params![id,revision,now],|r|r.get(0))
}

fn probes_enabled()->bool{
    std::env::var("NOVASTAFF_WEBHOOK_PROBES").ok().as_deref()==Some("1")
}
#[derive(Deserialize)] pub struct Request {id:i64}
pub async fn issue_form(State(db):State<Db>,Form(f):Form<Request>)->Result<Redirect,Err>{
    let mut c=db.lock().map_err(|_|bad())?;
    if !issue(&mut c,f.id,chrono::Utc::now().timestamp()).map_err(err)?{return Err(bad())}
    Ok(Redirect::to("/#webhook-subscriptions"))
}
pub async fn probe_form(State(db):State<Db>,Form(f):Form<Request>)->Result<Redirect,Err>{
    // Deployers must explicitly enable verification after applying independent egress restrictions.
    if !probes_enabled(){return Err(bad())}
    let probe={
        let mut c=db.lock().map_err(|_|bad())?;
        reserve(&mut c,f.id,chrono::Utc::now().timestamp()).map_err(err)?.ok_or_else(bad)?
    };
    if let Ok(plan)=crate::webhook_network::transport::prepare(&probe.url).await {
        let matched=plan.verify_endpoint(&probe.token,||probes_enabled()&&db.lock().map(|c|pending(&c,&probe,chrono::Utc::now().timestamp()).unwrap_or(false)).unwrap_or(false)).await;
        if matched{
            let mut c=db.lock().map_err(|_|bad())?;
            if !accept(&mut c,&probe,chrono::Utc::now().timestamp()).map_err(err)?{return Err(bad())}
        }
    }
    Ok(Redirect::to("/#webhook-subscriptions"))
}

pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
    h.push_str("<h3>Endpoint ownership</h3><p>Generate a challenge, then configure the broker endpoint's exact HTTPS URL to return the token in a single X-NovaStaff-Verification response header on GET, with a 200 status. No staffing information is sent. Challenges expire after 15 minutes; proofs expire after seven days or a destination change.</p>");
    h.push_str(if probes_enabled(){"<p>Manual verification probes are enabled by server configuration.</p>"}else{"<p>Manual outbound verification is disabled by the server configuration.</p>"});
    h.push_str(r#"<form method="post" action="/webhook-proof-issue"><label>Subscription ID <input name="id" type="number" min="1" required></label><button>Generate ownership challenge</button></form><form method="post" action="/webhook-proof-check"><label>Subscription ID <input name="id" type="number" min="1" required></label><button>Check endpoint ownership</button></form><div class="tablewrap"><table><tr><th>Subscription</th><th>Revision</th><th>Challenge token</th><th>Attempts</th><th>State</th><th>Verified until UTC</th></tr>"#);
    h.push_str(&crate::rows(c,"SELECT CAST(d.subscription_id AS TEXT),CAST(d.revision AS TEXT),CASE WHEN p.verified_until IS NULL AND p.expires_at>CAST(strftime('%s','now') AS INTEGER) THEN p.token ELSE '' END,COALESCE(CAST(p.attempts AS TEXT),'0'),CASE WHEN s.enabled=0 THEN 'Disabled' WHEN p.verified_until>CAST(strftime('%s','now') AS INTEGER) THEN 'Verified' WHEN p.subscription_id IS NULL THEN 'Not verified' WHEN p.expires_at<=CAST(strftime('%s','now') AS INTEGER) THEN 'Expired' WHEN p.attempts>=5 THEN 'Attempts exhausted' ELSE 'Awaiting proof' END,COALESCE(datetime(p.verified_until,'unixepoch'),'') FROM webhook_destinations d JOIN webhook_subscriptions s ON s.id=d.subscription_id LEFT JOIN webhook_endpoint_proofs p ON p.subscription_id=d.subscription_id AND p.revision=d.revision ORDER BY d.subscription_id").map_err(err)?.join(""));
    h.push_str("</table></div>");Ok(())
}

#[cfg(test)] mod tests {
    use super::*;
    #[test] fn proof_is_revision_bound_and_expires(){
        let mut c=Connection::open_in_memory().unwrap();
        c.execute_batch("CREATE TABLE webhook_subscriptions(id INTEGER PRIMARY KEY,enabled INTEGER); CREATE TABLE webhook_destinations(subscription_id INTEGER PRIMARY KEY,revision INTEGER,url TEXT); INSERT INTO webhook_subscriptions VALUES(1,1),(2,1); INSERT INTO webhook_destinations VALUES(1,1,'https://hooks.example.com/x'),(2,1,'https://hooks.example.com/y');").unwrap();
        init(&c).unwrap();
        assert!(issue(&mut c,1,1000).unwrap());
        assert!(!issue(&mut c,1,1001).unwrap());
        assert!(!verified(&c,1,1,1001).unwrap());
        let p=reserve(&mut c,1,1001).unwrap().unwrap();
        assert!(reserve(&mut c,1,1002).unwrap().is_none());
        assert!(accept(&mut c,&p,1003).unwrap());
        assert!(!accept(&mut c,&p,1004).unwrap());
        assert!(verified(&c,1,1,1004).unwrap());
        assert!(!verified(&c,2,1,1004).unwrap());
        assert!(!verified(&c,1,1,1003+PROOF_TTL).unwrap());
        c.execute("UPDATE webhook_destinations SET revision=2 WHERE subscription_id=1",[]).unwrap();
        assert!(!verified(&c,1,1,1004).unwrap());
        assert!(!verified(&c,1,2,1004).unwrap());
        assert!(issue(&mut c,1,1100).unwrap());
        let p=reserve(&mut c,1,1101).unwrap().unwrap();
        c.execute("UPDATE webhook_subscriptions SET enabled=0 WHERE id=1",[]).unwrap();
        assert!(!accept(&mut c,&p,1102).unwrap());
    }
}
