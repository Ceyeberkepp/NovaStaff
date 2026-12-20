//! Externally approved W-2 net-pay preparation and reconciliation.
//! No ACH file, bank credentials, transfer initiation or payment-provider API.
use axum::{extract::{State,Form},http::StatusCode,response::Redirect};
use rusqlite::{Connection,TransactionBehavior,params};
use serde::Deserialize;
use crate::{Db,Err,bad,err,valid,valid_date,rows};
const SCHEMA:&str="CREATE TABLE IF NOT EXISTS w2_payment_instructions(
 id INTEGER PRIMARY KEY,gross_preview_id INTEGER NOT NULL REFERENCES w2_gross_previews(id),
 batch_id INTEGER NOT NULL REFERENCES payroll_batches(id),worker_id INTEGER NOT NULL REFERENCES candidates(id),
 worker_name TEXT NOT NULL,week_start TEXT NOT NULL,week_end TEXT NOT NULL,pay_date TEXT NOT NULL,
 gross_cents INTEGER NOT NULL CHECK(gross_cents>0),net_cents INTEGER NOT NULL CHECK(net_cents>0 AND net_cents<=gross_cents),
 method TEXT NOT NULL CHECK(method IN ('External direct deposit','External check')),
 payroll_item_ref TEXT NOT NULL UNIQUE,approval_ref TEXT NOT NULL,provider_ref TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
 CREATE TABLE IF NOT EXISTS w2_payment_handoffs(
 instruction_id INTEGER PRIMARY KEY REFERENCES w2_payment_instructions(id),
 handoff_ref TEXT NOT NULL UNIQUE,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
 CREATE TABLE IF NOT EXISTS w2_payment_receipts(
 instruction_id INTEGER PRIMARY KEY REFERENCES w2_payment_instructions(id),
 payment_date TEXT NOT NULL,amount_cents INTEGER NOT NULL CHECK(amount_cents>0),
 evidence_ref TEXT NOT NULL UNIQUE,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
 CREATE TABLE IF NOT EXISTS w2_payment_cancellations(
 instruction_id INTEGER PRIMARY KEY REFERENCES w2_payment_instructions(id),
 reason TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
 CREATE INDEX IF NOT EXISTS w2_payment_worker_week ON w2_payment_instructions(worker_id,week_start,week_end);
 CREATE TRIGGER IF NOT EXISTS w2_payment_duplicate BEFORE INSERT ON w2_payment_instructions WHEN EXISTS(
 SELECT 1 FROM w2_payment_instructions i WHERE NOT EXISTS(SELECT 1 FROM w2_payment_cancellations c WHERE c.instruction_id=i.id)
 AND (i.worker_id=NEW.worker_id AND i.week_start<=NEW.week_end AND i.week_end>=NEW.week_start
 OR EXISTS(SELECT 1 FROM w2_gross_preview_sources a JOIN w2_gross_preview_sources b ON a.timesheet_id=b.timesheet_id WHERE a.preview_id=i.gross_preview_id AND b.preview_id=NEW.gross_preview_id)))
 BEGIN SELECT RAISE(ABORT,'Worker time already reserved for payment'); END;
 CREATE TRIGGER IF NOT EXISTS w2_payment_handoff_guard BEFORE INSERT ON w2_payment_handoffs WHEN EXISTS(SELECT 1 FROM w2_payment_cancellations WHERE instruction_id=NEW.instruction_id)
 OR EXISTS(SELECT 1 FROM w2_payment_receipts WHERE instruction_id=NEW.instruction_id)
 BEGIN SELECT RAISE(ABORT,'Cannot hand off a closed instruction'); END;
 CREATE TRIGGER IF NOT EXISTS w2_payment_cancel_guard BEFORE INSERT ON w2_payment_cancellations WHEN EXISTS(SELECT 1 FROM w2_payment_handoffs WHERE instruction_id=NEW.instruction_id)
 OR EXISTS(SELECT 1 FROM w2_payment_receipts WHERE instruction_id=NEW.instruction_id)
 BEGIN SELECT RAISE(ABORT,'Cannot cancel after external handoff'); END;
 CREATE TRIGGER IF NOT EXISTS w2_payment_receipt_guard BEFORE INSERT ON w2_payment_receipts WHEN NOT EXISTS(SELECT 1 FROM w2_payment_handoffs WHERE instruction_id=NEW.instruction_id)
 OR EXISTS(SELECT 1 FROM w2_payment_cancellations WHERE instruction_id=NEW.instruction_id)
 OR NOT EXISTS(SELECT 1 FROM w2_payment_instructions i WHERE i.id=NEW.instruction_id AND i.net_cents=NEW.amount_cents AND NEW.payment_date>=i.week_end)
 BEGIN SELECT RAISE(ABORT,'Invalid or conflicting payment receipt'); END;";
pub fn init(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch(SCHEMA)?;
 for t in ["w2_payment_instructions","w2_payment_handoffs","w2_payment_receipts","w2_payment_cancellations"]{
  c.execute_batch(&format!("CREATE TRIGGER IF NOT EXISTS {t}_no_update BEFORE UPDATE ON {t} BEGIN SELECT RAISE(ABORT,'Historical payment record'); END; CREATE TRIGGER IF NOT EXISTS {t}_no_delete BEFORE DELETE ON {t} BEGIN SELECT RAISE(ABORT,'Historical payment record'); END;"))?;
 }Ok(())
}
fn enabled()->bool{std::env::var("NOVASTAFF_W2_PAYMENT_REGISTER").ok().as_deref()==Some("1")}
fn permitted()->Result<(),Err>{if enabled(){Ok(())}else{Err((StatusCode::SERVICE_UNAVAILABLE,"External payment register disabled".into()))}}
fn conflict(s:&str)->Err{(StatusCode::CONFLICT,s.into())}
fn amount(s:&str)->Option<i64>{
 let (w,f)=s.split_once('.').unwrap_or((s,""));
 if w.is_empty()||!w.bytes().all(|x|x.is_ascii_digit())||f.len()>2||!f.bytes().all(|x|x.is_ascii_digit()){return None}
 let n=w.parse::<i64>().ok()?.checked_mul(100)?.checked_add(if f.is_empty(){0}else{f.parse::<i64>().ok()?*if f.len()==1{10}else{1}})?;
 if (1..=1_000_000_000).contains(&n){Some(n)}else{None}
}
// All preview sources must have matching approved W-2 records and the same externally reviewed batch.
// No newer time for this worker/week can be omitted; mixed classification is not supported.
const PREPARE_SQL:&str="INSERT INTO w2_payment_instructions(gross_preview_id,batch_id,worker_id,worker_name,week_start,week_end,pay_date,gross_cents,net_cents,method,payroll_item_ref,approval_ref,provider_ref)
 SELECT g.id,b.id,g.worker_id,g.worker_name,g.week_start,g.week_end,?3,g.gross_cents,?5,?6,?7,?8,b.provider_ref
 FROM w2_gross_previews g JOIN payroll_batches b ON b.id=?2
 WHERE g.id=?1 AND g.gross_cents=?4 AND ?5<=g.gross_cents AND ?3>=g.week_end AND length(trim(b.provider_ref))>0
 AND EXISTS(SELECT 1 FROM w2_gross_preview_sources x WHERE x.preview_id=g.id)
 AND NOT EXISTS(SELECT 1 FROM w2_gross_preview_sources x
 LEFT JOIN timesheets t ON t.id=x.timesheet_id LEFT JOIN placements p ON p.id=t.placement_id
 LEFT JOIN submissions s ON s.id=p.submission_id LEFT JOIN jobs j ON j.id=s.job_id LEFT JOIN onboarding o ON o.placement_id=p.id
 LEFT JOIN payroll_batch_items bi ON bi.timesheet_id=x.timesheet_id AND bi.batch_id=b.id
 WHERE x.preview_id=g.id AND (t.id IS NULL OR bi.timesheet_id IS NULL OR t.status!='Approved' OR t.review_ref!=x.time_review_ref OR t.work_date!=x.work_date OR t.minutes!=x.minutes OR p.id!=x.placement_id OR s.candidate_id!=g.worker_id OR j.model!='W-2' OR COALESCE(o.review_status,'')!='Evidence recorded' OR bi.worker_id!=g.worker_id OR bi.work_date!=x.work_date OR bi.minutes!=x.minutes))
 AND NOT EXISTS(SELECT 1 FROM timesheets t JOIN placements p ON p.id=t.placement_id JOIN submissions s ON s.id=p.submission_id WHERE s.candidate_id=g.worker_id AND t.work_date BETWEEN g.week_start AND g.week_end AND NOT EXISTS(SELECT 1 FROM w2_gross_preview_sources x WHERE x.preview_id=g.id AND x.timesheet_id=t.id))";
#[derive(Deserialize)]pub struct Prepare{gross_id:i64,batch_id:i64,pay_date:String,gross:String,net:String,method:String,payroll_ref:String,approval_ref:String,attest:Option<String>}
pub async fn prepare(State(db):State<Db>,Form(f):Form<Prepare>)->Result<Redirect,Err>{
 permitted()?;
 let gross=amount(&f.gross).ok_or_else(bad)?;let net=amount(&f.net).ok_or_else(bad)?;
 if f.gross_id<=0||f.batch_id<=0||net>gross||!valid_date(&f.pay_date)||!valid(&f.payroll_ref,200)||!valid(&f.approval_ref,200)||!matches!(f.method.as_str(),"External direct deposit"|"External check")||f.attest.as_deref()!=Some("confirmed"){return Err(bad())}
 let mut c=db.lock().map_err(|_|bad())?;
 let tx=c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(err)?;
 if tx.execute(PREPARE_SQL,params![f.gross_id,f.batch_id,f.pay_date,gross,net,f.method,f.payroll_ref.trim(),f.approval_ref.trim()]).map_err(|_|conflict("Duplicate payment reservation or payroll item reference"))?!=1{return Err(conflict("Gross, batch, worker or source time does not match the reviewed payment"))}
 tx.commit().map_err(err)?;Ok(Redirect::to("/#payroll"))
}
#[derive(Deserialize)]pub struct Handoff{id:i64,reference:String,attest:Option<String>}
pub async fn handoff(State(db):State<Db>,Form(f):Form<Handoff>)->Result<Redirect,Err>{
 permitted()?;if f.id<=0||!valid(&f.reference,200)||f.attest.as_deref()!=Some("confirmed"){return Err(bad())}
 let c=db.lock().map_err(|_|bad())?;
 // A handoff may already represent an external action: preserve it even if the planned payment date is past.
 c.execute("INSERT INTO w2_payment_handoffs(instruction_id,handoff_ref) VALUES(?1,?2)",params![f.id,f.reference.trim()]).map_err(|_|conflict("Instruction unavailable or already handed off"))?;
 Ok(Redirect::to("/#payroll"))
}
#[derive(Deserialize)]pub struct Cancel{id:i64,reason:String,attest:Option<String>}
pub async fn cancel(State(db):State<Db>,Form(f):Form<Cancel>)->Result<Redirect,Err>{
 permitted()?;if f.id<=0||!valid(&f.reason,300)||f.attest.as_deref()!=Some("confirmed"){return Err(bad())}
 let c=db.lock().map_err(|_|bad())?;
 c.execute("INSERT INTO w2_payment_cancellations(instruction_id,reason) VALUES(?1,?2)",params![f.id,f.reason.trim()]).map_err(|_|conflict("Cancellation unavailable after handoff; reconcile externally"))?;
 Ok(Redirect::to("/#payroll"))
}
#[derive(Deserialize)]pub struct Receipt{id:i64,date:String,net:String,reference:String,attest:Option<String>}
pub async fn receipt(State(db):State<Db>,Form(f):Form<Receipt>)->Result<Redirect,Err>{
 permitted()?;let net=amount(&f.net).ok_or_else(bad)?;
 if f.id<=0||!valid_date(&f.date)||!valid(&f.reference,200)||f.attest.as_deref()!=Some("confirmed"){return Err(bad())}
 let c=db.lock().map_err(|_|bad())?;
 if c.execute("INSERT INTO w2_payment_receipts(instruction_id,payment_date,amount_cents,evidence_ref) SELECT ?1,?2,?3,?4 WHERE ?2<=date('now')",params![f.id,f.date,net,f.reference.trim()]).map_err(|_|conflict("Incorrect amount, duplicate receipt or missing handoff"))?!=1{return Err(conflict("Payment must already have completed"))}
 Ok(Redirect::to("/#payroll"))
}
pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
 h.push_str("<h2>W-2 external payment register</h2><p>Record independently finalized full weekly payroll payments. This does not calculate net pay, create ACH files, send money or post accounting entries. Contractor payments remain in the separate contractor settlement workflow. No bank account, routing number or employee tax ID is required. Partial/split payments, returns and reversals require outside reconciliation; do not retry after handoff.</p>");
 if enabled(){
 h.push_str(r#"<form method="post" action="/w2-payment-prepare"><label>Gross preview ID<input name="gross_id" type="number" min="1" required></label><label>Externally reviewed time batch ID<input name="batch_id" type="number" min="1" required></label><label>Expected pay date<input name="pay_date" type="date" required></label><label>Final reviewed gross ($)<input name="gross" inputmode="decimal" required></label><label>Final approved net ($)<input name="net" inputmode="decimal" required></label><label>External method<select name="method"><option>External direct deposit</option><option>External check</option></select></label><label>Unique external payroll item reference<input name="payroll_ref" maxlength="200" required></label><label>Independent payroll approval evidence<input name="approval_ref" maxlength="200" required></label><label><input type="checkbox" name="attest" value="confirmed" required> I verified the actual payroll calculation, all deductions and taxes, jurisdictional obligations, complete workweek, recipient and payment authorization externally. This exact full amount is unpaid and has not been queued elsewhere.</label><button>Prepare payment record</button></form>
 <form method="post" action="/w2-payment-handoff"><label>Instruction ID<input name="id" type="number" min="1" required></label><label>Unique external handoff reference<input name="reference" maxlength="200" required></label><label><input type="checkbox" name="attest" value="confirmed" required> I verified this instruction was handed off externally once. No NovaStaff transfer is initiated.</label><button>Record external handoff</button></form>
 <form method="post" action="/w2-payment-receipt"><label>Instruction ID<input name="id" type="number" min="1" required></label><label>Actual payment date<input name="date" type="date" required></label><label>Full net amount actually paid ($)<input name="net" inputmode="decimal" required></label><label>Unique payment evidence reference<input name="reference" maxlength="200" required></label><label><input type="checkbox" name="attest" value="confirmed" required> I independently verified the full payment completed externally, with no outstanding return or correction.</label><button>Record external payment receipt</button></form>
 <form method="post" action="/w2-payment-cancel"><label>Prepared instruction ID<input name="id" type="number" min="1" required></label><label>Cancellation reason<input name="reason" maxlength="300" required></label><label><input type="checkbox" name="attest" value="confirmed" required> I verified this has not been handed off, scheduled or paid externally.</label><button>Cancel before handoff</button></form>"#);
 }else{h.push_str("<p>Payment register writes are disabled by server configuration.</p>")}
 h.push_str("<div class='tablewrap'><table><thead><tr><th>ID</th><th>Worker</th><th>Gross preview</th><th>Batch</th><th>Pay date</th><th>Gross ($)</th><th>Net ($)</th><th>Method</th><th>Payroll reference</th><th>Approval</th><th>Status</th><th>Handoff</th><th>Actual date</th><th>Receipt / cancel reason</th></tr></thead><tbody>");
 h.push_str(&rows(c,"SELECT CAST(i.id AS TEXT),i.worker_name,CAST(i.gross_preview_id AS TEXT),CAST(i.batch_id AS TEXT),i.pay_date,printf('%d.%02d',i.gross_cents/100,i.gross_cents%100),printf('%d.%02d',i.net_cents/100,i.net_cents%100),i.method,i.payroll_item_ref,i.approval_ref,CASE WHEN r.instruction_id IS NOT NULL THEN 'Externally paid' WHEN h.instruction_id IS NOT NULL THEN 'Handed off - verify externally' WHEN c.instruction_id IS NOT NULL THEN 'Cancelled before handoff' ELSE 'Prepared - not sent' END,COALESCE(h.handoff_ref,''),COALESCE(r.payment_date,''),COALESCE(r.evidence_ref,c.reason,'') FROM w2_payment_instructions i LEFT JOIN w2_payment_handoffs h ON h.instruction_id=i.id LEFT JOIN w2_payment_receipts r ON r.instruction_id=i.id LEFT JOIN w2_payment_cancellations c ON c.instruction_id=i.id ORDER BY i.id DESC LIMIT 100").map_err(err)?.join(""));
 h.push_str("</tbody></table></div>");Ok(())
}
#[cfg(test)]mod tests{use super::*;#[test]fn amounts(){assert_eq!(amount("123.45"),Some(12345));assert_eq!(amount("0"),None);assert_eq!(amount("-1"),None);assert_eq!(amount("1.001"),None);assert_eq!(amount("10000000.01"),None);}}

#[cfg(test)]mod workflow_tests{
 use super::*;
 #[test]fn lifecycle(){
 let c=Connection::open_in_memory().unwrap();crate::init(&c).unwrap();crate::native_payroll::init(&c).unwrap();init(&c).unwrap();init(&c).unwrap();
 c.execute_batch("INSERT INTO companies VALUES(1,'Broker','Broker');
 INSERT INTO candidates VALUES(1,'Worker','');INSERT INTO jobs VALUES(1,1,'Job','GA','W-2');
 INSERT INTO submissions(id,job_id,candidate_id,stage) VALUES(1,1,1,'Selected');INSERT INTO placements(id,submission_id) VALUES(1,1);
 INSERT INTO onboarding(placement_id,classification_ref,agreement_ref,eligibility_ref,review_status,notes) VALUES(1,'class','agreement','evidence','Evidence recorded','');
 INSERT INTO timesheets(id,placement_id,work_date,minutes,bill_cents,status,review_ref) VALUES(1,1,'2020-01-01',480,5000,'Approved','time1');
 INSERT INTO w2_gross_previews(worker_id,worker_name,week_start,week_end,rate_cents,regular_minutes,overtime_minutes,gross_cents,review_ref) VALUES(1,'Worker','2020-01-01','2020-01-07',2500,480,0,20000,'preview');
 INSERT INTO w2_gross_preview_sources(preview_id,timesheet_id,placement_id,work_date,minutes,rate_cents,time_review_ref) VALUES(1,1,1,'2020-01-01',480,2500,'time1');
 INSERT INTO payroll_batches(id,period_start,period_end,reference,provider_ref) VALUES(1,'2020-01-01','2020-01-07','batch','review');
 INSERT INTO payroll_batch_items(batch_id,timesheet_id,worker_id,worker_name,work_date,minutes) VALUES(1,1,1,'Worker','2020-01-01',480);").unwrap();
 let prep=|reference:&str,gross:i64|c.execute(PREPARE_SQL,params![1,1,"2020-01-08",gross,15000,"External direct deposit",reference,"approved"]);
 assert_eq!(prep("wrong",19999).unwrap(),0);assert_eq!(prep("id1",20000).unwrap(),1);assert!(prep("dup",20000).is_err());
 assert!(c.execute("INSERT INTO w2_payment_receipts(instruction_id,payment_date,amount_cents,evidence_ref) VALUES(1,'2020-01-08',15000,'receipt')",[]).is_err());
 c.execute("INSERT INTO w2_payment_cancellations(instruction_id,reason) VALUES(1,'not sent')",[]).unwrap();
 assert!(c.execute("INSERT INTO w2_payment_handoffs(instruction_id,handoff_ref) VALUES(1,'handoff')",[]).is_err());
 assert_eq!(prep("id2",20000).unwrap(),1);c.execute("INSERT INTO w2_payment_handoffs(instruction_id,handoff_ref) VALUES(2,'handoff')",[]).unwrap();
 assert!(c.execute("INSERT INTO w2_payment_cancellations(instruction_id,reason) VALUES(2,'not sent')",[]).is_err());
 assert!(c.execute("INSERT INTO w2_payment_receipts(instruction_id,payment_date,amount_cents,evidence_ref) VALUES(2,'2020-01-08',14999,'wrong')",[]).is_err());
 c.execute("INSERT INTO w2_payment_receipts(instruction_id,payment_date,amount_cents,evidence_ref) VALUES(2,'2020-01-08',15000,'receipt')",[]).unwrap();
 assert!(prep("id3",20000).is_err());assert!(c.execute("DELETE FROM w2_payment_instructions",[]).is_err());
 }
}
