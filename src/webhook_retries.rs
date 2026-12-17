//! Internal retry policy and attempt history. No outbound HTTP worker.
use rusqlite::{Connection,params};
use crate::{Err,err};
const MAX_ATTEMPTS:i64=5;
pub fn delay(attempt:i64)->Option<i64>{match attempt{1=>Some(30),2=>Some(120),3=>Some(600),4=>Some(1800),_=>None}}
pub fn init(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch("CREATE TABLE IF NOT EXISTS webhook_attempts(id INTEGER PRIMARY KEY,queue_id INTEGER NOT NULL REFERENCES webhook_queue(id),attempt INTEGER NOT NULL CHECK(attempt BETWEEN 1 AND 5),result TEXT NOT NULL CHECK(result IN ('Delivered','Transient failure','Permanent failure','Uncertain')),http_status INTEGER CHECK(http_status BETWEEN 100 AND 599),recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,next_at INTEGER,UNIQUE(queue_id,attempt));")
}
pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
 h.push_str(r#"<h3>Delivery attempt history</h3><p>No network worker is enabled. This table is reserved for future delivery outcomes. Uncertain outcomes require review; they are not automatically retried.</p><div class="tablewrap"><table><tr><th>Queue ID</th><th>Attempt</th><th>Result</th><th>HTTP status</th><th>Recorded UTC</th><th>Next retry UTC</th></tr>"#);
 h.push_str(&crate::rows(c,"SELECT CAST(queue_id AS TEXT),CAST(attempt AS TEXT),result,COALESCE(CAST(http_status AS TEXT),''),recorded_at,COALESCE(datetime(next_at,'unixepoch'),'') FROM webhook_attempts ORDER BY id DESC LIMIT 200").map_err(err)?.join(""));h.push_str("</table></div>");Ok(())
}
/// For a future authorized worker. Records an outcome, not a reservation or network operation.
pub fn record(c:&mut Connection,id:i64,result:&str,status:Option<i64>,now:i64)->rusqlite::Result<bool>{
 if id<=0||now<=0||now>i64::MAX-1800||!matches!(result,"Delivered"|"Transient failure"|"Permanent failure"|"Uncertain")||status.map(|v|!(100..=599).contains(&v)).unwrap_or(false){return Ok(false)}
 if result=="Delivered"&&!status.map(|v|(200..=299).contains(&v)).unwrap_or(false){return Ok(false)}
 let tx=c.transaction()?;
 let active:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM webhook_queue q JOIN webhook_subscriptions s ON s.id=q.subscription_id WHERE q.id=?1 AND q.status='Pending configuration' AND s.enabled=1)",params![id],|r|r.get(0))?;
 if !active{return Ok(false)}
 let previous=tx.query_row("SELECT attempt,result,next_at FROM webhook_attempts WHERE queue_id=?1 ORDER BY attempt DESC LIMIT 1",params![id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,Option<i64>>(2)?)));
 let n=match previous{Ok((n,state,due))=>{if state!="Transient failure"||n>=MAX_ATTEMPTS||!due.map(|v|v<=now).unwrap_or(false){return Ok(false)}n+1},Err(rusqlite::Error::QueryReturnedNoRows)=>1,Err(e)=>return Err(e)};
 let next=if result=="Transient failure"{delay(n).map(|d|now+d)}else{None};
 tx.execute("INSERT INTO webhook_attempts(queue_id,attempt,result,http_status,next_at) VALUES(?1,?2,?3,?4,?5)",params![id,n,result,status,next])?;tx.commit()?;Ok(true)
}
#[cfg(test)]mod tests{use super::*;#[test]fn backoff_bounds(){assert_eq!(delay(1),Some(30));assert_eq!(delay(4),Some(1800));assert_eq!(delay(5),None);assert_eq!(delay(0),None);}
#[test]fn retry_gate(){let mut c=Connection::open_in_memory().unwrap();crate::init(&c).unwrap();crate::integration_events::init(&c).unwrap();crate::webhook_subscriptions::init(&c).unwrap();init(&c).unwrap();c.execute_batch("INSERT INTO companies(id,name,kind) VALUES(1,'Test','Broker'); INSERT INTO webhook_subscriptions(company_id,label,event_type) VALUES(1,'Test','job.created'); INSERT INTO jobs(company_id,title,state,model) VALUES(1,'Test','GA','W-2');").unwrap();assert!(record(&mut c,1,"Transient failure",Some(503),1000).unwrap());assert!(!record(&mut c,1,"Delivered",Some(200),1029).unwrap());assert!(record(&mut c,1,"Delivered",Some(200),1030).unwrap());assert!(!record(&mut c,1,"Delivered",Some(200),2000).unwrap());}}
