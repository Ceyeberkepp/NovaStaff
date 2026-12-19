//! Hourly 1099 payable review and recording of independently executed payments.
//! No payment initiation, sensitive tax data, tax calculation, or filing.
use axum::{extract::{State,Form},http::StatusCode,response::Redirect};
use rusqlite::{Connection,TransactionBehavior,params};
use serde::Deserialize;
use crate::{Db,Err,bad,err,valid,valid_date,cents,rows};

const SCHEMA:&str="CREATE TABLE IF NOT EXISTS contractor_payables(
 id INTEGER PRIMARY KEY,timesheet_id INTEGER NOT NULL REFERENCES timesheets(id),
 worker_id INTEGER NOT NULL REFERENCES candidates(id),worker_name TEXT NOT NULL,
 placement_id INTEGER NOT NULL REFERENCES placements(id),work_date TEXT NOT NULL,
 minutes INTEGER NOT NULL CHECK(minutes BETWEEN 1 AND 1440),
 rate_cents INTEGER NOT NULL CHECK(rate_cents BETWEEN 1 AND 1000000),
 amount_cents INTEGER NOT NULL CHECK(amount_cents>0 AND amount_cents=(minutes*rate_cents+30)/60),
 time_ref TEXT NOT NULL,classification_ref TEXT NOT NULL,agreement_ref TEXT NOT NULL,
 invoice_ref TEXT NOT NULL,w9_review_ref TEXT NOT NULL,review_ref TEXT NOT NULL UNIQUE,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
 CREATE INDEX IF NOT EXISTS contractor_payables_time ON contractor_payables(timesheet_id);
 CREATE TABLE IF NOT EXISTS contractor_voids(
 payable_id INTEGER PRIMARY KEY REFERENCES contractor_payables(id),
 reason TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
 CREATE TABLE IF NOT EXISTS contractor_settlements(
 payable_id INTEGER PRIMARY KEY REFERENCES contractor_payables(id),
 payment_date TEXT NOT NULL,amount_cents INTEGER NOT NULL CHECK(amount_cents>0),
 evidence_ref TEXT NOT NULL UNIQUE,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
 CREATE TRIGGER IF NOT EXISTS contractor_payable_no_update BEFORE UPDATE ON contractor_payables BEGIN SELECT RAISE(ABORT,'Payable snapshot is immutable'); END;
 CREATE TRIGGER IF NOT EXISTS contractor_payable_no_delete BEFORE DELETE ON contractor_payables BEGIN SELECT RAISE(ABORT,'Payable snapshot is immutable'); END;
 CREATE TRIGGER IF NOT EXISTS contractor_settlement_no_update BEFORE UPDATE ON contractor_settlements BEGIN SELECT RAISE(ABORT,'Settlement evidence is immutable'); END;
 CREATE TRIGGER IF NOT EXISTS contractor_settlement_no_delete BEFORE DELETE ON contractor_settlements BEGIN SELECT RAISE(ABORT,'Settlement evidence is immutable'); END;
 CREATE TRIGGER IF NOT EXISTS contractor_void_no_update BEFORE UPDATE ON contractor_voids BEGIN SELECT RAISE(ABORT,'Void evidence is immutable'); END;
 CREATE TRIGGER IF NOT EXISTS contractor_void_no_delete BEFORE DELETE ON contractor_voids BEGIN SELECT RAISE(ABORT,'Void evidence is immutable'); END;
 CREATE TRIGGER IF NOT EXISTS contractor_no_duplicate BEFORE INSERT ON contractor_payables WHEN EXISTS(
 SELECT 1 FROM contractor_payables p WHERE p.timesheet_id=NEW.timesheet_id AND NOT EXISTS(SELECT 1 FROM contractor_voids v WHERE v.payable_id=p.id))
 OR EXISTS(SELECT 1 FROM labor_costs WHERE timesheet_id=NEW.timesheet_id)
 BEGIN SELECT RAISE(ABORT,'Time already reserved or cost recorded'); END;
 CREATE TRIGGER IF NOT EXISTS contractor_void_guard BEFORE INSERT ON contractor_voids WHEN EXISTS(SELECT 1 FROM contractor_settlements WHERE payable_id=NEW.payable_id)
 BEGIN SELECT RAISE(ABORT,'Cannot void a settled payable'); END;
 CREATE TRIGGER IF NOT EXISTS contractor_settlement_guard BEFORE INSERT ON contractor_settlements WHEN EXISTS(SELECT 1 FROM contractor_voids WHERE payable_id=NEW.payable_id)
 OR NOT EXISTS(SELECT 1 FROM contractor_payables p WHERE p.id=NEW.payable_id AND p.amount_cents=NEW.amount_cents AND NEW.payment_date>=p.work_date AND NOT EXISTS(SELECT 1 FROM labor_costs WHERE timesheet_id=p.timesheet_id))
 BEGIN SELECT RAISE(ABORT,'Invalid settlement'); END;
 CREATE TRIGGER IF NOT EXISTS contractor_labor_guard BEFORE INSERT ON labor_costs WHEN EXISTS(
 SELECT 1 FROM contractor_payables p WHERE p.timesheet_id=NEW.timesheet_id
 AND NOT EXISTS(SELECT 1 FROM contractor_voids v WHERE v.payable_id=p.id)
 AND NOT EXISTS(SELECT 1 FROM contractor_settlements s WHERE s.payable_id=p.id AND s.amount_cents=NEW.cost_cents AND s.evidence_ref=NEW.reference))
 BEGIN SELECT RAISE(ABORT,'Use contractor settlement for reserved time'); END;
 CREATE TRIGGER IF NOT EXISTS contractor_no_w2_batch BEFORE INSERT ON payroll_batch_items WHEN EXISTS(
 SELECT 1 FROM contractor_payables p WHERE p.timesheet_id=NEW.timesheet_id AND NOT EXISTS(SELECT 1 FROM contractor_voids v WHERE v.payable_id=p.id))
 BEGIN SELECT RAISE(ABORT,'Contractor time requires manual classification reconciliation'); END;
 CREATE TRIGGER IF NOT EXISTS contractor_no_w2_preview BEFORE INSERT ON w2_gross_preview_sources WHEN EXISTS(
 SELECT 1 FROM contractor_payables p WHERE p.timesheet_id=NEW.timesheet_id AND NOT EXISTS(SELECT 1 FROM contractor_voids v WHERE v.payable_id=p.id))
 BEGIN SELECT RAISE(ABORT,'Contractor time requires manual classification reconciliation'); END;";
pub fn init(c:&Connection)->rusqlite::Result<()>{c.execute_batch(SCHEMA)}
fn enabled()->bool{std::env::var("NOVASTAFF_CONTRACTOR_PAYABLES").ok().as_deref()==Some("1")}
fn check_enabled()->Result<(),Err>{if enabled(){Ok(())}else{Err((StatusCode::SERVICE_UNAVAILABLE,"Contractor payable recording is disabled".into()))}}
fn conflict(s:&str)->Err{(StatusCode::CONFLICT,s.into())}

const PREPARE_SQL:&str="INSERT INTO contractor_payables(timesheet_id,worker_id,worker_name,placement_id,work_date,minutes,rate_cents,amount_cents,time_ref,classification_ref,agreement_ref,invoice_ref,w9_review_ref,review_ref)
 SELECT t.id,ca.id,ca.name,p.id,t.work_date,t.minutes,d.pay_cents,(t.minutes*d.pay_cents+30)/60,t.review_ref,o.classification_ref,o.agreement_ref,?3,?4,?5
 FROM timesheets t JOIN placements p ON p.id=t.placement_id JOIN submissions s ON s.id=p.submission_id
 JOIN candidates ca ON ca.id=s.candidate_id JOIN jobs j ON j.id=s.job_id JOIN job_details d ON d.job_id=j.id JOIN onboarding o ON o.placement_id=p.id
 WHERE t.id=?1 AND t.status='Approved' AND length(trim(t.review_ref))>0 AND j.model='1099'
 AND o.review_status='Evidence recorded' AND d.pay_cents=?2 AND d.pay_cents>0 AND (t.minutes*d.pay_cents+30)/60>0
 AND t.work_date<=date('now') AND NOT EXISTS(SELECT 1 FROM payroll_batch_items WHERE timesheet_id=t.id)
 AND NOT EXISTS(SELECT 1 FROM w2_gross_preview_sources WHERE timesheet_id=t.id)";
#[derive(Deserialize)]pub struct Prepare{timesheet_id:i64,rate:String,invoice_ref:String,w9_ref:String,review_ref:String,attest:Option<String>}
pub async fn prepare(State(db):State<Db>,Form(f):Form<Prepare>)->Result<Redirect,Err>{
 check_enabled()?;
 let rate=cents(&f.rate).filter(|n|*n>0).ok_or_else(bad)?;
 if f.timesheet_id<=0||![&f.invoice_ref,&f.w9_ref,&f.review_ref].iter().all(|r|valid(r,200))||f.attest.as_deref()!=Some("confirmed"){return Err(bad())}
 let c=db.lock().map_err(|_|bad())?;
 if c.execute(PREPARE_SQL,params![f.timesheet_id,rate,f.invoice_ref.trim(),f.w9_ref.trim(),f.review_ref.trim()]).map_err(|_|conflict("Duplicate payable or existing labor cost; reconcile the original record"))?!=1{return Err(conflict("Time must be approved, hourly 1099, with onboarding evidence and a matching reviewed rate; W-2 time is excluded"))}
 Ok(Redirect::to("/#payroll"))
}
#[derive(Deserialize)]pub struct Void{id:i64,reason:String}
pub async fn void(State(db):State<Db>,Form(f):Form<Void>)->Result<Redirect,Err>{
 check_enabled()?;if f.id<=0||!valid(&f.reason,300){return Err(bad())}
 let c=db.lock().map_err(|_|bad())?;
 if c.execute("INSERT INTO contractor_voids(payable_id,reason) SELECT id,?2 FROM contractor_payables WHERE id=?1 AND NOT EXISTS(SELECT 1 FROM contractor_settlements WHERE payable_id=?1)",params![f.id,f.reason.trim()]).map_err(|_|bad())?!=1{return Err(conflict("Only an unsettled payable can be voided"))}
 Ok(Redirect::to("/#payroll"))
}
const SETTLE_SQL:&str="INSERT INTO contractor_settlements(payable_id,payment_date,amount_cents,evidence_ref)
 SELECT p.id,?2,p.amount_cents,?4 FROM contractor_payables p
 JOIN timesheets t ON t.id=p.timesheet_id JOIN placements pl ON pl.id=t.placement_id
 JOIN submissions su ON su.id=pl.submission_id JOIN jobs j ON j.id=su.job_id
 JOIN onboarding o ON o.placement_id=pl.id JOIN job_details d ON d.job_id=j.id
 WHERE p.id=?1 AND p.amount_cents=?3 AND ?2>=p.work_date AND ?2<=date('now')
 AND t.status='Approved' AND t.work_date=p.work_date AND t.minutes=p.minutes AND t.review_ref=p.time_ref
 AND su.candidate_id=p.worker_id AND pl.id=p.placement_id AND j.model='1099'
 AND o.review_status='Evidence recorded' AND o.classification_ref=p.classification_ref AND o.agreement_ref=p.agreement_ref AND d.pay_cents=p.rate_cents
 AND NOT EXISTS(SELECT 1 FROM payroll_batch_items WHERE timesheet_id=t.id)
 AND NOT EXISTS(SELECT 1 FROM w2_gross_preview_sources WHERE timesheet_id=t.id)";
const COST_SQL:&str="INSERT INTO labor_costs(timesheet_id,cost_cents,reference) SELECT p.timesheet_id,s.amount_cents,s.evidence_ref FROM contractor_settlements s JOIN contractor_payables p ON p.id=s.payable_id WHERE s.payable_id=?1";
#[derive(Deserialize)]pub struct Settle{id:i64,date:String,amount:String,evidence:String,attest:Option<String>}
pub async fn settle(State(db):State<Db>,Form(f):Form<Settle>)->Result<Redirect,Err>{
 check_enabled()?;
 // Amount may exceed the per-hour rate ceiling; parse a bounded whole-dollar and cents string.
 let amount=parse_amount(&f.amount).ok_or_else(bad)?;
 if f.id<=0||!valid_date(&f.date)||!valid(&f.evidence,200)||f.attest.as_deref()!=Some("confirmed"){return Err(bad())}
 let mut c=db.lock().map_err(|_|bad())?;
 let tx=c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(err)?;
 if tx.execute(SETTLE_SQL,params![f.id,f.date,amount,f.evidence.trim()]).map_err(|_|conflict("Duplicate or conflicting settlement evidence"))?!=1{return Err(conflict("Payable, amount, date or source evidence changed; reconcile manually"))}
 if tx.execute(COST_SQL,[f.id]).map_err(err)?!=1{return Err(bad())}
 tx.commit().map_err(err)?;
 Ok(Redirect::to("/#payroll"))
}
fn parse_amount(s:&str)->Option<i64>{
 let (whole,frac)=s.split_once('.').unwrap_or((s,""));
 if whole.is_empty()||!whole.bytes().all(|b|b.is_ascii_digit())||frac.len()>2||!frac.bytes().all(|b|b.is_ascii_digit()){return None}
 let n=whole.parse::<i64>().ok()?.checked_mul(100)?.checked_add(if frac.is_empty(){0}else{frac.parse::<i64>().ok()?*if frac.len()==1{10}else{1}})?;
 if (1..=24_000_000).contains(&n){Some(n)}else{None}
}
pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
 h.push_str("<h2>1099 contractor payables</h2><p>Hourly assignments only. Review your independent classification, contractor invoice and tax documentation outside this workflow. Do not enter taxpayer IDs or banking details. Preparing a payable does not transfer money. Record only verified, externally completed full payments; partial payments, withholding, corrections and C2C require separate reconciliation.</p>");
 if enabled(){
 h.push_str(r#"<form method="post" action="/contractor-prepare"><label>Approved 1099 timesheet <select name="timesheet_id" required><option value="">Choose timesheet</option>"#);
 {let mut q=c.prepare("SELECT t.id,ca.name,t.work_date,t.minutes FROM timesheets t JOIN placements p ON p.id=t.placement_id JOIN submissions s ON s.id=p.submission_id JOIN candidates ca ON ca.id=s.candidate_id JOIN jobs j ON j.id=s.job_id JOIN onboarding o ON o.placement_id=p.id WHERE j.model='1099' AND t.status='Approved' AND o.review_status='Evidence recorded' AND NOT EXISTS(SELECT 1 FROM labor_costs l WHERE l.timesheet_id=t.id) AND NOT EXISTS(SELECT 1 FROM contractor_payables a WHERE a.timesheet_id=t.id AND NOT EXISTS(SELECT 1 FROM contractor_voids v WHERE v.payable_id=a.id)) ORDER BY t.work_date DESC,t.id DESC LIMIT 500").map_err(err)?;
 let items=q.query_map([],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,i64>(3)?))).map_err(err)?;
 for item in items{let(id,name,date,minutes)=item.map_err(err)?;h.push_str(&format!("<option value='{id}'>#{id} — {} — {} — {minutes} min.</option>",crate::escape(&name),crate::escape(&date)));}}
 h.push_str(r#"</select></label><label>Reviewed hourly rate ($)<input name="rate" inputmode="decimal" required></label><label>Contractor invoice reference<input name="invoice_ref" maxlength="200" required></label><label>W-9 review reference (not TIN)<input name="w9_ref" maxlength="200" required></label><label>Unique payable review reference<input name="review_ref" maxlength="200" required></label><label><input type="checkbox" name="attest" value="confirmed" required> I verified classification, contractual rate, invoice amount attributable to this timesheet, tax documentation and any applicable withholding outside NovaStaff. This full hourly amount is appropriate for payment without adjustments.</label><button>Prepare payable</button></form>
 <form method="post" action="/contractor-settle"><label>Payable ID<input name="id" type="number" min="1" required></label><label>External payment date<input name="date" type="date" required></label><label>Full amount actually paid ($)<input name="amount" inputmode="decimal" required></label><label>Unique reconciliation evidence reference<input name="evidence" maxlength="200" required></label><label><input name="attest" type="checkbox" value="confirmed" required> I verified the funds were already paid externally in full, without adjustments or withholding.</label><button>Record external payment</button></form>
 <form method="post" action="/contractor-void"><label>Unsettled payable ID<input name="id" type="number" min="1" required></label><label>Reason<input name="reason" maxlength="300" required></label><button>Void unpaid payable</button></form>"#);
 }else{h.push_str("<p>Contractor payable writes are disabled by server configuration.</p>")}
 h.push_str("<div class='tablewrap'><table><thead><tr><th>ID</th><th>Worker</th><th>Time ID</th><th>Date</th><th>Minutes</th><th>Hourly rate</th><th>Amount</th><th>Invoice</th><th>Review</th><th>Status</th><th>Settlement date</th><th>Evidence / void reason</th></tr></thead><tbody>");
 h.push_str(&rows(c,"SELECT CAST(p.id AS TEXT),p.worker_name,CAST(p.timesheet_id AS TEXT),p.work_date,CAST(p.minutes AS TEXT),printf('$%d.%02d',p.rate_cents/100,p.rate_cents%100),printf('$%d.%02d',p.amount_cents/100,p.amount_cents%100),p.invoice_ref,p.review_ref,CASE WHEN v.payable_id IS NOT NULL THEN 'Voided' WHEN s.payable_id IS NOT NULL THEN 'Externally paid' ELSE 'Prepared' END,COALESCE(s.payment_date,''),COALESCE(s.evidence_ref,v.reason,'') FROM contractor_payables p LEFT JOIN contractor_voids v ON v.payable_id=p.id LEFT JOIN contractor_settlements s ON s.payable_id=p.id ORDER BY p.id DESC LIMIT 100").map_err(err)?.join(""));
 h.push_str("</tbody></table></div>");Ok(())
}
#[cfg(test)]mod tests{use super::*;#[test]fn amounts(){assert_eq!(parse_amount("240000.00"),Some(24_000_000));assert_eq!(parse_amount("240000.01"),None);assert_eq!(parse_amount("12.3"),Some(1230));assert_eq!(parse_amount("0"),None);assert_eq!(parse_amount("2.001"),None);assert_eq!(parse_amount("-2"),None);}}

#[cfg(test)]mod workflow_tests{
 use super::*;
 #[test]fn payable_lifecycle(){
  let c=Connection::open_in_memory().unwrap();
  crate::init(&c).unwrap();crate::native_payroll::init(&c).unwrap();init(&c).unwrap();init(&c).unwrap();
  c.execute_batch("INSERT INTO companies VALUES(1,'Broker','Broker');
   INSERT INTO candidates VALUES(1,'Test contractor','');
   INSERT INTO jobs VALUES(1,1,'Test job','GA','1099');
   INSERT INTO job_details VALUES(1,'ref','hourly',1,1,2500,5000);
   INSERT INTO submissions(id,job_id,candidate_id,stage) VALUES(1,1,1,'Selected');
   INSERT INTO placements(id,submission_id) VALUES(1,1);
   INSERT INTO onboarding(placement_id,classification_ref,agreement_ref,eligibility_ref,review_status,notes) VALUES(1,'class','agreement','evidence','Evidence recorded','');
   INSERT INTO timesheets(id,placement_id,work_date,minutes,bill_cents,status,review_ref) VALUES(1,1,'2020-01-01',480,5000,'Approved','time1'),(2,1,'2020-01-02',60,5000,'Approved','time2');").unwrap();
  assert_eq!(c.execute(PREPARE_SQL,params![1,2400,"invoice","w9","r0"]).unwrap(),0);
  assert_eq!(c.execute(PREPARE_SQL,params![1,2500,"invoice","w9","r1"]).unwrap(),1);
  assert!(c.execute(PREPARE_SQL,params![1,2500,"invoice","w9","r2"]).is_err());
  assert!(c.execute("INSERT INTO labor_costs(timesheet_id,cost_cents,reference) VALUES(1,20000,'manual')",[]).is_err());
  assert_eq!(c.execute(SETTLE_SQL,params![1,"2020-01-02",19999,"pay1"]).unwrap(),0);
  assert_eq!(c.execute(SETTLE_SQL,params![1,"2020-01-02",20000,"pay1"]).unwrap(),1);
  assert_eq!(c.execute(COST_SQL,[1]).unwrap(),1);
  assert_eq!(c.query_row("SELECT cost_cents FROM labor_costs WHERE timesheet_id=1",[],|r|r.get::<_,i64>(0)).unwrap(),20000);
  assert!(c.execute(SETTLE_SQL,params![1,"2020-01-02",20000,"pay2"]).is_err());
  assert!(c.execute("INSERT INTO contractor_voids VALUES(1,'void',CURRENT_TIMESTAMP)",[]).is_err());
  assert_eq!(c.execute(PREPARE_SQL,params![2,2500,"invoice","w9","r3"]).unwrap(),1);
  c.execute("INSERT INTO contractor_voids(payable_id,reason) VALUES(2,'correction')",[]).unwrap();
  assert!(c.execute(SETTLE_SQL,params![2,"2020-01-02",2500,"pay2"]).is_err());
  assert_eq!(c.execute(PREPARE_SQL,params![2,2500,"invoice","w9","r4"]).unwrap(),1);
  c.execute("INSERT INTO payroll_batches(id,period_start,period_end,reference) VALUES(1,'2020-01-01','2020-01-02','batch')",[]).unwrap();
  assert!(c.execute("INSERT INTO payroll_batch_items(batch_id,timesheet_id,worker_id,worker_name,work_date,minutes) VALUES(1,1,1,'Test','2020-01-01',480)",[]).is_err());
 }
}
