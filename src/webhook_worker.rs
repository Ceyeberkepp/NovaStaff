//! Opt-in, single-flight webhook worker. No personal details leave NovaStaff.
use axum::{extract::{State,Form},response::Redirect};
use rusqlite::{Connection,params,OptionalExtension};
use serde::Deserialize;
use crate::{Db,Err,bad,err,webhook_reservations as reservations,webhook_network::transport::{self,PrepareError,Outcome}};
use std::time::Duration;

pub fn init(c:&Connection)->rusqlite::Result<()> {
    c.execute_batch("CREATE TABLE IF NOT EXISTS webhook_delivery_approvals(
        subscription_id INTEGER PRIMARY KEY REFERENCES webhook_subscriptions(id),
        company_id INTEGER NOT NULL REFERENCES companies(id),
        destination_revision INTEGER NOT NULL, secret_version INTEGER NOT NULL,
        approved_at INTEGER NOT NULL);")
}
/// Only known configured URLs may be used. Empty or invalid configuration fails closed.
fn configuration()->Option<Vec<String>>{
    if std::env::var("NOVASTAFF_WEBHOOK_DELIVERY").ok().as_deref()!=Some("1"){return None}
    let raw=std::env::var("NOVASTAFF_WEBHOOK_ALLOWED_URLS").ok()?;
    let urls:Vec<String>=raw.split(',').map(str::trim).map(str::to_owned).collect();
    if urls.is_empty()||urls.len()>32||urls.iter().any(|u|!crate::webhook_destinations::destination(u)){return None}
    let mut unique=Vec::new();
    for url in urls{if !unique.contains(&url){unique.push(url)}}
    Some(unique)
}
fn allowed(url:&str)->bool{configuration().map(|v|v.iter().any(|x|x==url)).unwrap_or(false)}
fn now()->i64{chrono::Utc::now().timestamp()}

fn approve(c:&Connection,id:i64,ts:i64)->rusqlite::Result<bool>{
    if id<=0||ts<=0{return Ok(false)}
    let n=c.execute("INSERT INTO webhook_delivery_approvals(subscription_id,company_id,destination_revision,secret_version,approved_at)
       SELECT s.id,s.company_id,d.revision,k.version,?2 FROM webhook_subscriptions s
       JOIN webhook_destinations d ON d.subscription_id=s.id
       JOIN webhook_secrets k ON k.subscription_id=s.id
       JOIN webhook_endpoint_proofs p ON p.subscription_id=s.id AND p.revision=d.revision
       WHERE s.id=?1 AND s.enabled=1 AND p.verified_until>?2
       ON CONFLICT(subscription_id) DO UPDATE SET company_id=excluded.company_id,
       destination_revision=excluded.destination_revision,secret_version=excluded.secret_version,approved_at=excluded.approved_at",params![id,ts])?;
    Ok(n==1)
}

#[derive(Deserialize)]pub struct Approval{id:i64}
pub async fn approve_form(State(db):State<Db>,Form(f):Form<Approval>)->Result<Redirect,Err>{
    let c=db.lock().map_err(|_|bad())?;
    if !approve(&c,f.id,now()).map_err(err)?{return Err(bad())}
    Ok(Redirect::to("/#webhook-subscriptions"))
}
pub async fn revoke_form(State(db):State<Db>,Form(f):Form<Approval>)->Result<Redirect,Err>{
    let c=db.lock().map_err(|_|bad())?;
    if c.execute("DELETE FROM webhook_delivery_approvals WHERE subscription_id=?1",params![f.id]).map_err(err)?!=1{return Err(bad())}
    Ok(Redirect::to("/#webhook-subscriptions"))
}

pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
    h.push_str("<h3>Automatic metadata delivery</h3><p>Approval permits queued and future event identifiers for this company only. No worker names, contact details, documents or pay data are included. Changing the destination or signing key requires new approval. Revoking approval prevents new sends; an already dispatched request may finish.</p>");
    h.push_str(if configuration().is_some(){"<p>Worker configuration enabled. Only server-allowlisted URLs can be contacted.</p>"}else{"<p>Worker disabled by server configuration.</p>"});
    h.push_str(r#"<form method="post" action="/webhook-delivery-approve"><label>Subscription ID <input name="id" type="number" min="1" required></label><button>Authorize metadata delivery</button></form><form method="post" action="/webhook-delivery-revoke"><label>Subscription ID <input name="id" type="number" min="1" required></label><button>Revoke authorization</button></form><div class="tablewrap"><table><tr><th>Subscription</th><th>Company</th><th>Approval</th><th>Approved UTC</th></tr>"#);
    h.push_str(&crate::rows(c,"SELECT CAST(s.id AS TEXT),CAST(s.company_id AS TEXT),CASE WHEN s.enabled=0 THEN 'Disabled' WHEN a.subscription_id IS NULL THEN 'Not approved' WHEN a.company_id<>s.company_id OR a.destination_revision<>d.revision OR a.secret_version<>k.version OR d.revision IS NULL OR k.version IS NULL THEN 'Approval stale' ELSE 'Approved configuration' END,COALESCE(datetime(a.approved_at,'unixepoch'),'') FROM webhook_subscriptions s LEFT JOIN webhook_delivery_approvals a ON a.subscription_id=s.id LEFT JOIN webhook_destinations d ON d.subscription_id=s.id LEFT JOIN webhook_secrets k ON k.subscription_id=s.id ORDER BY s.id").map_err(err)?.join(""));
    h.push_str("</table></div>");Ok(())
}

fn body(event:&str,event_id:i64,entity_id:i64,delivery_id:i64)->Option<Vec<u8>>{
    if !matches!(event,"job.created"|"contract.created"|"submission.created")||event_id<=0||entity_id<=0||delivery_id<=0{return None}
    Some(format!(r#"{{"schema_version":1,"event_type":"{event}","event_id":{event_id},"entity_id":{entity_id},"delivery_id":{delivery_id}}}"#).into_bytes())
}

struct Item{url:String,secret:[u8;32],body:Vec<u8>}
fn item(c:&Connection,r:&reservations::Reservation,ts:i64)->rusqlite::Result<Option<Item>>{
    if !reservations::current(c,r,ts)?{return Ok(None)}
    let row=c.query_row("SELECT s.id,d.url,e.event_type,e.id,e.entity_id FROM webhook_queue q JOIN webhook_subscriptions s ON s.id=q.subscription_id JOIN webhook_destinations d ON d.subscription_id=s.id JOIN integration_events e ON e.id=q.event_id WHERE q.id=?1",params![r.queue_id],|v|Ok((v.get::<_,i64>(0)?,v.get::<_,String>(1)?,v.get::<_,String>(2)?,v.get::<_,i64>(3)?,v.get::<_,i64>(4)?))).optional()?;
    let Some((id,url,event,event_id,entity_id))=row else{return Ok(None)};
    let Some((version,secret))=crate::webhook_vault::load(c,id) else{return Ok(None)};
    if version!=r.secret_version{return Ok(None)}
    let Some(body)=body(&event,event_id,entity_id,r.queue_id) else{return Ok(None)};
    Ok(Some(Item{url,secret,body}))
}

fn take(db:&Db,url:&str)->Result<Option<(reservations::Reservation,Option<Item>)>,()>{
    let mut c=db.lock().map_err(|_|())?;
    let Some(r)=reservations::claim(&mut c,now(),url).map_err(|_|())? else{return Ok(None)};
    let payload=item(&c,&r,now()).map_err(|_|())?;
    Ok(Some((r,payload)))
}
fn finish(db:&Db,r:&reservations::Reservation,result:&str,status:Option<i64>){
    // Do not log endpoints, secrets, payloads or untrusted network errors.
    if !db.lock().map(|mut c|reservations::complete(&mut c,r,result,status,now()).unwrap_or(false)).unwrap_or(false){
        eprintln!("NovaStaff: webhook attempt awaits reconciliation");
    }
}
async fn step(db:&Db,url:&str){
    if !allowed(url){return}
    let (r,item)=match take(db,url){
        Ok(Some(v))=>v,Ok(None)=>return,Err(())=>{eprintln!("NovaStaff: webhook queue unavailable");return}
    };
    let Some(item)=item else{finish(db,&r,"Permanent failure",None);return};
    if item.url!=url||!allowed(&item.url){finish(db,&r,"Transient failure",None);return}
    let plan=match transport::prepare(&item.url).await{
        Ok(p)=>p,
        Err(PrepareError::Rejected)=>{finish(db,&r,"Permanent failure",None);return}
        Err(PrepareError::DnsUnavailable|PrepareError::ClientUnavailable)=>{finish(db,&r,"Transient failure",None);return}
    };
    let result=plan.send(r.queue_id,&item.secret,item.body,||allowed(&item.url)
        && db.lock().map(|c|reservations::current(&c,&r,now()).unwrap_or(false)).unwrap_or(false)).await;
    match result{
        Outcome::NotSent=>finish(db,&r,"Transient failure",None),
        Outcome::Delivered(code)=>finish(db,&r,"Delivered",Some(i64::from(code))),
        Outcome::PermanentFailure(code)=>finish(db,&r,"Permanent failure",Some(i64::from(code))),
        Outcome::Uncertain(code)=>finish(db,&r,"Uncertain",code.map(i64::from)),
    }
}

pub fn start(db:Db){
    if configuration().is_none(){return}
    tokio::spawn(async move{
        loop{
            let Some(urls)=configuration() else{break};
            for url in urls{
                step(&db,&url).await;
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    });
}

#[cfg(test)]mod tests{
    use super::*;
    #[test]fn identifiers_only(){
        let b=body("submission.created",2,3,4).unwrap();
        assert_eq!(String::from_utf8(b).unwrap(),r#"{"schema_version":1,"event_type":"submission.created","event_id":2,"entity_id":3,"delivery_id":4}"#);
        assert!(body("candidate.created",1,2,3).is_none());
        assert!(body("job.created",0,2,3).is_none());
    }
}
