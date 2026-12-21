use axum::{extract::{State,Form},Extension,response::Redirect};
use rusqlite::{Connection,params};
use serde::Deserialize;
use crate::{Db,Err,bad,err,valid,admin_settings::{self,AdminActor}};
pub fn init(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch("CREATE TABLE IF NOT EXISTS contract_terms(contract_id INTEGER PRIMARY KEY REFERENCES contracts(id),effective_date TEXT NOT NULL DEFAULT '',end_date TEXT NOT NULL,updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,CHECK(effective_date='' OR end_date>=effective_date)); CREATE TABLE IF NOT EXISTS contract_renewal_reviews(id INTEGER PRIMARY KEY,contract_id INTEGER NOT NULL REFERENCES contracts(id),reviewed_end_date TEXT NOT NULL,decision TEXT NOT NULL CHECK(decision IN ('Review required','Negotiate renewal','Do not renew','Renewal recorded externally')),reference TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);")
}
pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
 h.push_str(r#"<section id="contract-renewals" class="workspace"><div class="eyebrow">CONTRACT MANAGEMENT</div><h2>Contract expiration and renewal review</h2><p>Dates are recorded terms, not a determination of legal validity. Upcoming and past due alerts are calculated in UTC when the page loads. Nothing renews automatically.</p><form method="post" action="/contract-terms"><label>Contract ID <input name="id" type="number" min="1" required></label><label>Effective date <input name="effective" type="date"></label><label>End date <input name="end" type="date" required></label><button>Record terms</button></form><div class="tablewrap"><table><tr><th>Contract ID</th><th>Company</th><th>Title</th><th>Contract status</th><th>End date</th><th>Expiration alert</th></tr>"#);
 h.push_str(&crate::rows(c,"SELECT CAST(k.id AS TEXT),c.name,k.title,k.status,COALESCE(t.end_date,'Not recorded'),CASE WHEN k.status IN ('Terminated','Expired') THEN 'Closed' WHEN t.end_date IS NULL THEN 'Date required' WHEN t.end_date<date('now') THEN 'Past recorded end date' WHEN t.end_date=date('now') THEN 'Ends today' WHEN t.end_date<=date('now','+30 days') THEN 'Within 30 days' WHEN t.end_date<=date('now','+60 days') THEN 'Within 60 days' WHEN t.end_date<=date('now','+90 days') THEN 'Within 90 days' ELSE 'Beyond 90 days' END FROM contracts k JOIN companies c ON c.id=k.company_id LEFT JOIN contract_terms t ON t.contract_id=k.id ORDER BY CASE WHEN t.end_date IS NULL THEN 1 ELSE 0 END,t.end_date,k.id").map_err(err)?.join(""));
 h.push_str(r#"</table></div><h3>Record renewal decision</h3><form method="post" action="/contract-renewal-review"><label>Contract ID <input name="id" type="number" min="1" required></label><label>Reviewed end date <input name="end" type="date" required></label><label>Decision <select name="decision"><option>Review required</option><option>Negotiate renewal</option><option>Do not renew</option><option>Renewal recorded externally</option></select></label><label>Reference or review note <input name="reference" maxlength="500" required></label><button>Record review</button></form><div class="tablewrap"><table><tr><th>Contract</th><th>Reviewed date</th><th>Decision</th><th>Reference</th><th>Recorded UTC</th></tr>"#);
 h.push_str(&crate::rows(c,"SELECT CAST(contract_id AS TEXT),reviewed_end_date,decision,reference,created_at FROM contract_renewal_reviews ORDER BY id DESC LIMIT 100").map_err(err)?.join(""));
 h.push_str("</table></div></section>");Ok(())
}
fn dates(e:&str,d:&str)->bool{crate::valid_date(d)&&(e.is_empty()||(crate::valid_date(e)&&e<=d))}
#[derive(Deserialize)]pub struct Terms{id:i64,effective:String,end:String}
pub async fn terms(State(db):State<Db>,Extension(actor):Extension<AdminActor>,Form(f):Form<Terms>)->Result<Redirect,Err>{
 if f.id<=0||!dates(&f.effective,&f.end){return Err(bad())}
 let mut c=db.lock().map_err(|_|bad())?;let tx=c.transaction().map_err(err)?;
 tx.execute("INSERT INTO contract_terms(contract_id,effective_date,end_date) VALUES(?1,?2,?3) ON CONFLICT(contract_id) DO UPDATE SET effective_date=excluded.effective_date,end_date=excluded.end_date,updated_at=CURRENT_TIMESTAMP",params![f.id,f.effective,f.end]).map_err(|_|bad())?;
 admin_settings::record(&tx,&actor,"Recorded contract terms",&f.id.to_string()).map_err(err)?;tx.commit().map_err(err)?;Ok(Redirect::to("/#contract-renewals"))
}
#[derive(Deserialize)]pub struct Review{id:i64,end:String,decision:String,reference:String}
pub async fn review(State(db):State<Db>,Extension(actor):Extension<AdminActor>,Form(f):Form<Review>)->Result<Redirect,Err>{
 if f.id<=0||!crate::valid_date(&f.end)||!valid(&f.reference,500)||!matches!(f.decision.as_str(),"Review required"|"Negotiate renewal"|"Do not renew"|"Renewal recorded externally"){return Err(bad())}
 let mut c=db.lock().map_err(|_|bad())?;let tx=c.transaction().map_err(err)?;
 if tx.execute("INSERT INTO contract_renewal_reviews(contract_id,reviewed_end_date,decision,reference) SELECT contract_id,end_date,?3,?4 FROM contract_terms WHERE contract_id=?1 AND end_date=?2",params![f.id,f.end,f.decision,f.reference.trim()]).map_err(err)?!=1{return Err(bad())}
 admin_settings::record(&tx,&actor,"Recorded contract renewal review",&f.id.to_string()).map_err(err)?;tx.commit().map_err(err)?;Ok(Redirect::to("/#contract-renewals"))
}
#[cfg(test)]mod tests{use super::*;#[test]fn date_order(){assert!(dates("","2027-01-01"));assert!(dates("2026-12-01","2027-01-01"));assert!(!dates("2027-02-01","2027-01-01"));assert!(!dates("","2027-02-30"));}}
