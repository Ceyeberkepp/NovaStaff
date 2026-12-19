//! Review-only gross pay estimates; no ledger, payment, or tax filing side effects.
use axum::{extract::{State,Form},http::StatusCode,response::Redirect};
use chrono::{NaiveDate,Duration,Utc,TimeZone,Offset};
use chrono_tz::America::{Chicago,New_York};
use rusqlite::{Connection,TransactionBehavior,params};
use serde::Deserialize;
use crate::{Db,Err,bad,err,valid,valid_date,cents,money,rows};

pub fn init(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch("CREATE TABLE IF NOT EXISTS w2_gross_previews(
 id INTEGER PRIMARY KEY, worker_id INTEGER NOT NULL REFERENCES candidates(id), worker_name TEXT NOT NULL,
 week_start TEXT NOT NULL, week_end TEXT NOT NULL, rate_cents INTEGER NOT NULL CHECK(rate_cents BETWEEN 1 AND 1000000),
 regular_minutes INTEGER NOT NULL CHECK(regular_minutes BETWEEN 0 AND 2400),
 overtime_minutes INTEGER NOT NULL CHECK(overtime_minutes>=0 AND regular_minutes+overtime_minutes BETWEEN 1 AND 10080),
 gross_cents INTEGER NOT NULL CHECK(gross_cents>0), review_ref TEXT NOT NULL UNIQUE,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, CHECK(overtime_minutes=0 OR regular_minutes=2400));
 CREATE TABLE IF NOT EXISTS w2_gross_preview_sources(
 preview_id INTEGER NOT NULL REFERENCES w2_gross_previews(id),
 timesheet_id INTEGER NOT NULL REFERENCES timesheets(id), placement_id INTEGER NOT NULL,
 work_date TEXT NOT NULL, minutes INTEGER NOT NULL CHECK(minutes BETWEEN 1 AND 1440),
 rate_cents INTEGER NOT NULL CHECK(rate_cents BETWEEN 1 AND 1000000), time_review_ref TEXT NOT NULL,
 PRIMARY KEY(preview_id,timesheet_id));
 CREATE TRIGGER IF NOT EXISTS w2_preview_no_update BEFORE UPDATE ON w2_gross_previews BEGIN SELECT RAISE(ABORT,'Historical preview'); END;
 CREATE TRIGGER IF NOT EXISTS w2_preview_no_delete BEFORE DELETE ON w2_gross_previews BEGIN SELECT RAISE(ABORT,'Historical preview'); END;
 CREATE TRIGGER IF NOT EXISTS w2_source_no_update BEFORE UPDATE ON w2_gross_preview_sources BEGIN SELECT RAISE(ABORT,'Historical preview'); END;
 CREATE TRIGGER IF NOT EXISTS w2_source_no_delete BEFORE DELETE ON w2_gross_preview_sources BEGIN SELECT RAISE(ABORT,'Historical preview'); END;")
}
fn enabled()->bool{std::env::var("NOVASTAFF_W2_GROSS_PREVIEW").ok().as_deref()==Some("1")}
fn conflict(message:&str)->Err{(StatusCode::CONFLICT,message.into())}
#[derive(Debug,PartialEq,Eq)]
struct Gross{regular:i64,overtime:i64,cents:i64}
fn calculate(rate:i64,minutes:i64)->Option<Gross>{
 if !(1..=1_000_000).contains(&rate)||!(1..=10_080).contains(&minutes){return None}
 let regular=minutes.min(2400);let overtime=minutes-regular;
 // Exact integer numerator in 1/120 of one cent, rounded once for the full week.
 let gross=(rate*(2*regular+3*overtime)+60)/120;
 if gross==0{return None}
 Some(Gross{regular,overtime,cents:gross})
}
const SOURCE_SQL:&str="SELECT t.id,t.placement_id,t.work_date,t.minutes,t.status,t.review_ref,j.model,d.pay_cents,o.review_status
 FROM timesheets t JOIN placements p ON p.id=t.placement_id JOIN submissions s ON s.id=p.submission_id
 JOIN jobs j ON j.id=s.job_id LEFT JOIN job_details d ON d.job_id=j.id LEFT JOIN onboarding o ON o.placement_id=p.id
 WHERE s.candidate_id=?1 AND t.work_date BETWEEN ?2 AND ?3 ORDER BY t.work_date,t.id";
#[derive(Deserialize)]
pub struct Preview{worker_id:i64,week_start:String,hourly_rate:String,review_ref:String,attestation:Option<String>}
pub async fn create(State(db):State<Db>,Form(f):Form<Preview>)->Result<Redirect,Err>{
 if !enabled(){return Err((StatusCode::SERVICE_UNAVAILABLE,"Gross-pay preview is disabled".into()))}
 if f.worker_id<=0||!valid_date(&f.week_start)||!valid(&f.review_ref,200)||f.attestation.as_deref()!=Some("confirmed"){return Err(bad())}
 let rate=cents(&f.hourly_rate).filter(|n|*n>0).ok_or_else(bad)?;
 let start=NaiveDate::parse_from_str(&f.week_start,"%Y-%m-%d").map_err(|_|bad())?;
 let end=start.checked_add_signed(Duration::days(6)).ok_or_else(bad)?;
 // Use only completed calendar-date workweeks; reviewer must verify the midnight boundary.
 if end>=Utc::now().with_timezone(&Chicago).date_naive(){return Err(conflict("The full workweek must be complete"))}
 let next=end.checked_add_signed(Duration::days(1)).ok_or_else(bad)?;
 let a=start.and_hms_opt(0,0,0).ok_or_else(bad)?;
 let b=next.and_hms_opt(0,0,0).ok_or_else(bad)?;
 for zone in [Chicago,New_York]{
  let left=zone.from_local_datetime(&a).single().ok_or_else(bad)?;
  let right=zone.from_local_datetime(&b).single().ok_or_else(bad)?;
  if left.offset().fix()!=right.offset().fix(){return Err(conflict("Workweeks crossing daylight-saving transitions require manual review"))}
 }
 let end=end.format("%Y-%m-%d").to_string();
 let mut c=db.lock().map_err(|_|bad())?;
 let tx=c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(err)?;
 let name:String=tx.query_row("SELECT name FROM candidates WHERE id=?1",[f.worker_id],|r|r.get(0)).map_err(|_|bad())?;
 let sources={
  let mut q=tx.prepare(SOURCE_SQL).map_err(err)?;
  let data=q.query_map(params![f.worker_id,f.week_start,end],|r|Ok((
   r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,String>(2)?,r.get::<_,i64>(3)?,
   r.get::<_,String>(4)?,r.get::<_,String>(5)?,r.get::<_,String>(6)?,
   r.get::<_,Option<i64>>(7)?,r.get::<_,Option<String>>(8)?
  ))).map_err(err)?;
  data.collect::<rusqlite::Result<Vec<_>>>().map_err(err)?
 };
 if sources.is_empty(){return Err(conflict("No time records for that worker and workweek"))}
 let(mut total,mut by_day)=(0i64,std::collections::BTreeMap::<String,i64>::new());
 for (_,_,date,minutes,status,reference,model,job_rate,onboarding) in &sources{
  if status!="Approved"||!valid(reference,300){return Err(conflict("Every recorded time entry must be approved with review evidence; resolve exceptions outside this preview"))}
  if model!="W-2"||*job_rate!=Some(rate)||onboarding.as_deref()!=Some("Evidence recorded"){
   return Err(conflict("Only W-2 placements with recorded onboarding evidence and a single matching reviewed rate are supported"))
  }
  if !valid_date(date)||!(1..=1440).contains(minutes){return Err(conflict("Invalid source time"))}
  let day=by_day.entry(date.clone()).or_default();*day+=*minutes;
  if *day>1440{return Err(conflict("Recorded minutes exceed one full day across placements"))}
  total+=*minutes;
 }
 let gross=calculate(rate,total).ok_or_else(bad)?;
 tx.execute("INSERT INTO w2_gross_previews(worker_id,worker_name,week_start,week_end,rate_cents,regular_minutes,overtime_minutes,gross_cents,review_ref) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
  params![f.worker_id,name,f.week_start,end,rate,gross.regular,gross.overtime,gross.cents,f.review_ref.trim()]).map_err(|_|conflict("Could not save preview; use a unique review reference"))?;
 let id=tx.last_insert_rowid();
 for (time,placement,date,minutes,_,reference,_,_,_) in sources{
  tx.execute("INSERT INTO w2_gross_preview_sources(preview_id,timesheet_id,placement_id,work_date,minutes,rate_cents,time_review_ref) VALUES(?1,?2,?3,?4,?5,?6,?7)",params![id,time,placement,date,minutes,rate,reference]).map_err(err)?;
 }
 tx.commit().map_err(err)?;
 Ok(Redirect::to("/#payroll"))
}
pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
 h.push_str("<h2>W-2 gross-pay preview</h2><p>Historical estimates only. Not payroll runs, wage statements, tax calculations, or funds transfers. A new review creates a separate snapshot; never sum previews or treat them as payable amounts.</p>");
 if enabled(){
  h.push_str(r#"<form method="post" action="/w2-gross-preview"><label>Worker <select name="worker_id" required><option value="">Select worker</option>"#);
  {let mut q=c.prepare("SELECT DISTINCT ca.id,ca.name FROM candidates ca JOIN submissions s ON s.candidate_id=ca.id JOIN jobs j ON j.id=s.job_id WHERE j.model='W-2' ORDER BY ca.name,ca.id").map_err(err)?;
   for entry in q.query_map([],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?))).map_err(err)?{
    let(id,name)=entry.map_err(err)?;h.push_str(&format!("<option value='{id}'>{} (#{id})</option>",crate::escape(&name)));
   }}
  h.push_str(r#"</select></label><label>Established workweek start <input name="week_start" type="date" required></label><label>Reviewed hourly pay rate ($) <input name="hourly_rate" inputmode="decimal" required></label><label>Unique independent review reference <input name="review_ref" maxlength="200" required></label><label><input type="checkbox" name="attestation" value="confirmed" required> I verified this is a closed seven-day workweek starting at local midnight in Eastern or Central time; all hours across assignments are recorded, the worker is covered and nonexempt, the same hourly rate applied throughout, no additional wages or premiums apply, and the applicable wage and overtime rules were reviewed.</label><button>Save gross-pay estimate</button></form>"#);
 }else{h.push_str("<p>Creating previews is disabled by server configuration.</p>");}
 h.push_str("<div class='tablewrap'><table><thead><tr><th>Preview</th><th>Worker</th><th>Week start</th><th>Week end</th><th>Rate</th><th>Regular min.</th><th>Overtime min.</th><th>Gross estimate</th><th>Review reference</th><th>Saved UTC</th></tr></thead><tbody>");
 {let mut q=c.prepare("SELECT id,worker_name,week_start,week_end,rate_cents,regular_minutes,overtime_minutes,gross_cents,review_ref,created_at FROM w2_gross_previews ORDER BY id DESC LIMIT 100").map_err(err)?;
  let iter=q.query_map([],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,i64>(4)?,r.get::<_,i64>(5)?,r.get::<_,i64>(6)?,r.get::<_,i64>(7)?,r.get::<_,String>(8)?,r.get::<_,String>(9)?))).map_err(err)?;
  for entry in iter{let(id,name,start,end,rate,regular,ot,gross,reference,created)=entry.map_err(err)?;
   h.push_str(&format!("<tr><td>{id}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{regular}</td><td>{ot}</td><td>{}</td><td>{}</td><td>{}</td></tr>",crate::escape(&name),crate::escape(&start),crate::escape(&end),money(rate),money(gross),crate::escape(&reference),crate::escape(&created)));
  }}
 h.push_str("</tbody></table></div><h3>Source timesheets (latest 100 previews)</h3><div class='tablewrap'><table><thead><tr><th>Preview</th><th>Timesheet</th><th>Placement</th><th>Work date</th><th>Minutes</th><th>Time review reference</th></tr></thead><tbody>");
 h.push_str(&rows(c,"SELECT CAST(preview_id AS TEXT),CAST(timesheet_id AS TEXT),CAST(placement_id AS TEXT),work_date,CAST(minutes AS TEXT),time_review_ref FROM w2_gross_preview_sources WHERE preview_id IN (SELECT id FROM w2_gross_previews ORDER BY id DESC LIMIT 100) ORDER BY preview_id DESC,work_date,timesheet_id").map_err(err)?.join(""));
 h.push_str("</tbody></table></div>");Ok(())
}
#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn examples(){
  assert_eq!(calculate(2000,2400),Some(Gross{regular:2400,overtime:0,cents:80000}));
  assert_eq!(calculate(2000,2700),Some(Gross{regular:2400,overtime:300,cents:95000}));
  assert_eq!(calculate(1501,2401),Some(Gross{regular:2400,overtime:1,cents:60078}));
  assert_eq!(calculate(2000,0),None);assert_eq!(calculate(2000,10081),None);assert_eq!(calculate(0,100),None);
 }
}
