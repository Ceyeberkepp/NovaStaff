//! Reviewed broker billing runs using the existing single-timesheet invoice ledger.
use axum::{extract::{State,Form},http::StatusCode,response::Redirect};
use rusqlite::{Connection,TransactionBehavior,params};
use serde::Deserialize;
use crate::{Db,Err,bad,err,valid,valid_date,rows};
const SCHEMA:&str="CREATE TABLE IF NOT EXISTS broker_billing_runs(
 id INTEGER PRIMARY KEY,company_id INTEGER NOT NULL REFERENCES companies(id),company_name TEXT NOT NULL,
 period_start TEXT NOT NULL,period_end TEXT NOT NULL,terms_days INTEGER NOT NULL CHECK(terms_days BETWEEN 0 AND 365),
 agreement_ref TEXT NOT NULL,review_ref TEXT NOT NULL UNIQUE,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 CHECK(period_start<=period_end));
 CREATE TABLE IF NOT EXISTS broker_billing_items(
 run_id INTEGER NOT NULL REFERENCES broker_billing_runs(id),draft_id INTEGER NOT NULL REFERENCES invoice_drafts(id),
 timesheet_id INTEGER NOT NULL REFERENCES timesheets(id),work_date TEXT NOT NULL,minutes INTEGER NOT NULL,
 bill_cents INTEGER NOT NULL,amount_cents INTEGER NOT NULL CHECK(amount_cents>0 AND amount_cents=(minutes*bill_cents+30)/60),PRIMARY KEY(run_id,draft_id));
 CREATE INDEX IF NOT EXISTS broker_billing_draft ON broker_billing_items(draft_id);
 CREATE TABLE IF NOT EXISTS broker_billing_cancels(run_id INTEGER PRIMARY KEY REFERENCES broker_billing_runs(id),reason TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
 CREATE TABLE IF NOT EXISTS broker_billing_issues(run_id INTEGER PRIMARY KEY REFERENCES broker_billing_runs(id),issued_date TEXT NOT NULL,due_date TEXT NOT NULL,review_ref TEXT NOT NULL UNIQUE,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
 CREATE TRIGGER IF NOT EXISTS broker_item_guard BEFORE INSERT ON broker_billing_items WHEN EXISTS(
 SELECT 1 FROM broker_billing_items i WHERE i.draft_id=NEW.draft_id AND NOT EXISTS(SELECT 1 FROM broker_billing_cancels c WHERE c.run_id=i.run_id))
 OR EXISTS(SELECT 1 FROM issued_invoices WHERE draft_id=NEW.draft_id)
 BEGIN SELECT RAISE(ABORT,'Draft already reserved or issued'); END;
 CREATE TRIGGER IF NOT EXISTS broker_cancel_guard BEFORE INSERT ON broker_billing_cancels WHEN EXISTS(SELECT 1 FROM broker_billing_issues WHERE run_id=NEW.run_id)
 BEGIN SELECT RAISE(ABORT,'Issued run cannot be cancelled'); END;
 CREATE TRIGGER IF NOT EXISTS broker_issue_guard BEFORE INSERT ON broker_billing_issues WHEN EXISTS(SELECT 1 FROM broker_billing_cancels WHERE run_id=NEW.run_id)
 BEGIN SELECT RAISE(ABORT,'Cancelled run cannot be issued'); END;
 CREATE TRIGGER IF NOT EXISTS broker_manual_issue_guard BEFORE INSERT ON issued_invoices WHEN EXISTS(
 SELECT 1 FROM broker_billing_items i JOIN broker_billing_runs r ON r.id=i.run_id WHERE i.draft_id=NEW.draft_id
 AND NOT EXISTS(SELECT 1 FROM broker_billing_cancels c WHERE c.run_id=i.run_id)
 AND NOT EXISTS(SELECT 1 FROM broker_billing_issues x WHERE x.run_id=i.run_id AND NEW.reference='BR-'||i.run_id||'-'||i.draft_id AND NEW.amount_cents=i.amount_cents AND NEW.company_name=r.company_name AND NEW.issued_date=x.issued_date AND NEW.due_date=x.due_date))
 BEGIN SELECT RAISE(ABORT,'Issue this draft through its reserved broker run'); END;";
pub fn init(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch(SCHEMA)?;
 for t in ["broker_billing_runs","broker_billing_items","broker_billing_cancels","broker_billing_issues"]{
  c.execute_batch(&format!("CREATE TRIGGER IF NOT EXISTS {t}_no_update BEFORE UPDATE ON {t} BEGIN SELECT RAISE(ABORT,'Billing history is immutable'); END; CREATE TRIGGER IF NOT EXISTS {t}_no_delete BEFORE DELETE ON {t} BEGIN SELECT RAISE(ABORT,'Billing history is immutable'); END;"))?;
 }Ok(())
}
fn enabled()->bool{std::env::var("NOVASTAFF_BROKER_BILLING").ok().as_deref()==Some("1")}
fn permit()->Result<(),Err>{if enabled(){Ok(())}else{Err((StatusCode::SERVICE_UNAVAILABLE,"Broker billing disabled".into()))}}
fn conflict(s:&str)->Err{(StatusCode::CONFLICT,s.into())}
const CREATE_RUN:&str="INSERT INTO broker_billing_runs(company_id,company_name,period_start,period_end,terms_days,agreement_ref,review_ref)
 SELECT c.id,c.name,?2,?3,p.payment_days,p.agreement_ref,?4 FROM companies c JOIN company_profiles p ON p.company_id=c.id WHERE c.id=?1 AND c.kind='Broker' AND length(trim(p.agreement_ref))>0 AND ?3<=date('now')";
const DRAFTS:&str="INSERT INTO invoice_drafts(timesheet_id,amount_cents)
 SELECT t.id,(t.minutes*t.bill_cents+30)/60 FROM timesheets t JOIN placements p ON p.id=t.placement_id JOIN submissions s ON s.id=p.submission_id JOIN jobs j ON j.id=s.job_id JOIN broker_billing_runs r ON r.id=?1 AND r.company_id=j.company_id
 WHERE t.status='Approved' AND t.work_date BETWEEN r.period_start AND r.period_end AND (t.minutes*t.bill_cents+30)/60>0 AND NOT EXISTS(SELECT 1 FROM invoice_drafts d WHERE d.timesheet_id=t.id)";
const ITEMS:&str="INSERT INTO broker_billing_items(run_id,draft_id,timesheet_id,work_date,minutes,bill_cents,amount_cents)
 SELECT r.id,d.id,t.id,t.work_date,t.minutes,t.bill_cents,d.amount_cents FROM invoice_drafts d JOIN timesheets t ON t.id=d.timesheet_id JOIN placements p ON p.id=t.placement_id JOIN submissions s ON s.id=p.submission_id JOIN jobs j ON j.id=s.job_id JOIN broker_billing_runs r ON r.id=?1 AND r.company_id=j.company_id
 WHERE t.status='Approved' AND t.work_date BETWEEN r.period_start AND r.period_end AND d.amount_cents=(t.minutes*t.bill_cents+30)/60 AND d.amount_cents>0
 AND NOT EXISTS(SELECT 1 FROM issued_invoices i WHERE i.draft_id=d.id)
 AND NOT EXISTS(SELECT 1 FROM broker_billing_items i WHERE i.draft_id=d.id AND NOT EXISTS(SELECT 1 FROM broker_billing_cancels c WHERE c.run_id=i.run_id))";
#[derive(Deserialize)]pub struct Prepare{company_id:i64,start:String,end:String,review_ref:String}
pub async fn prepare(State(db):State<Db>,Form(f):Form<Prepare>)->Result<Redirect,Err>{
 permit()?;if f.company_id<=0||!valid_date(&f.start)||!valid_date(&f.end)||f.start>f.end||!valid(&f.review_ref,200){return Err(bad())}
 let mut c=db.lock().map_err(|_|bad())?;let tx=c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(err)?;
 if tx.execute(CREATE_RUN,params![f.company_id,f.start,f.end,f.review_ref.trim()]).map_err(|_|conflict("Duplicate billing review reference"))?!=1{return Err(conflict("Broker must have reviewed agreement and valid completed period"))}
 let id=tx.last_insert_rowid();tx.execute(DRAFTS,[id]).map_err(err)?;
 let count=tx.execute(ITEMS,[id]).map_err(err)?;
 if count==0||count>500{return Err(conflict("No eligible unreserved drafts, or more than 500 lines; choose a smaller period"))}
 tx.commit().map_err(err)?;Ok(Redirect::to("/#invoices"))
}
const ISSUE_RUN:&str="INSERT INTO broker_billing_issues(run_id,issued_date,due_date,review_ref)
 SELECT r.id,?2,date(?2,'+'||r.terms_days||' days'),?3 FROM broker_billing_runs r JOIN companies c ON c.id=r.company_id JOIN company_profiles cp ON cp.company_id=c.id
 WHERE r.id=?1 AND ?2>=r.period_end AND ?2<=date('now') AND c.kind='Broker' AND c.name=r.company_name AND cp.payment_days=r.terms_days AND cp.agreement_ref=r.agreement_ref
 AND EXISTS(SELECT 1 FROM broker_billing_items WHERE run_id=r.id)
 AND NOT EXISTS(SELECT 1 FROM broker_billing_items i JOIN invoice_drafts d ON d.id=i.draft_id JOIN timesheets t ON t.id=d.timesheet_id JOIN placements p ON p.id=t.placement_id JOIN submissions s ON s.id=p.submission_id JOIN jobs j ON j.id=s.job_id WHERE i.run_id=r.id AND (d.timesheet_id!=i.timesheet_id OR d.amount_cents!=i.amount_cents OR t.status!='Approved' OR t.work_date!=i.work_date OR t.minutes!=i.minutes OR t.bill_cents!=i.bill_cents OR j.company_id!=r.company_id OR EXISTS(SELECT 1 FROM issued_invoices v WHERE v.draft_id=i.draft_id)))";
const ISSUE_LINES:&str="INSERT INTO issued_invoices(draft_id,company_name,amount_cents,issued_date,due_date,reference)
 SELECT i.draft_id,r.company_name,i.amount_cents,x.issued_date,x.due_date,'BR-'||r.id||'-'||i.draft_id
 FROM broker_billing_items i JOIN broker_billing_runs r ON r.id=i.run_id JOIN broker_billing_issues x ON x.run_id=r.id WHERE r.id=?1";
#[derive(Deserialize)]pub struct Issue{id:i64,date:String,review_ref:String,attest:Option<String>}
pub async fn issue(State(db):State<Db>,Form(f):Form<Issue>)->Result<Redirect,Err>{
 permit()?;if f.id<=0||!valid_date(&f.date)||!valid(&f.review_ref,200)||f.attest.as_deref()!=Some("confirmed"){return Err(bad())}
 let mut c=db.lock().map_err(|_|bad())?;let tx=c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(err)?;
 if tx.execute(ISSUE_RUN,params![f.id,f.date,f.review_ref.trim()]).map_err(|_|conflict("Cancelled or already issued run, or duplicate review reference"))?!=1{return Err(conflict("Run sources or agreement changed; cancel and prepare a new run"))}
 let expected:i64=tx.query_row("SELECT COUNT(*) FROM broker_billing_items WHERE run_id=?1",[f.id],|r|r.get(0)).map_err(err)?;
 if tx.execute(ISSUE_LINES,[f.id]).map_err(|_|conflict("Invoice reference collision or already issued draft"))? as i64!=expected{return Err(bad())}
 tx.commit().map_err(err)?;Ok(Redirect::to("/#invoices"))
}
#[derive(Deserialize)]pub struct Cancel{id:i64,reason:String}
pub async fn cancel(State(db):State<Db>,Form(f):Form<Cancel>)->Result<Redirect,Err>{
 permit()?;if f.id<=0||!valid(&f.reason,300){return Err(bad())}
 let c=db.lock().map_err(|_|bad())?;
 c.execute("INSERT INTO broker_billing_cancels(run_id,reason) VALUES(?1,?2)",params![f.id,f.reason.trim()]).map_err(|_|conflict("Run already issued, cancelled or missing"))?;
 Ok(Redirect::to("/#invoices"))
}
pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
 h.push_str("<h2>Broker billing runs</h2><p>Prepare eligible approved, unissued hourly drafts by broker and date range, then review and issue them together as separate existing invoices. A run is not a consolidated invoice or an email delivery. Previously issued and reserved drafts are excluded. Check all rates, contract terms, taxes, premiums and additional charges externally before issue. Cancelling an unissued run releases its drafts for future use.</p>");
 if enabled(){
 h.push_str(r#"<form method="post" action="/broker-billing-prepare"><label>Broker<select name="company_id" required><option value="">Select broker</option>"#);
 {let mut q=c.prepare("SELECT c.id,c.name FROM companies c JOIN company_profiles p ON p.company_id=c.id WHERE c.kind='Broker' AND length(trim(p.agreement_ref))>0 ORDER BY c.name,c.id").map_err(err)?;
 let items=q.query_map([],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?))).map_err(err)?;
 for item in items{let(id,name)=item.map_err(err)?;h.push_str(&format!("<option value='{id}'>{}</option>",crate::escape(&name)));}}
 h.push_str(r#"</select></label><label>Period start<input name="start" type="date" required></label><label>Period end<input name="end" type="date" required></label><label>Unique preparation reference<input name="review_ref" maxlength="200" required></label><button>Prepare broker billing run</button></form>
 <form method="post" action="/broker-billing-issue"><label>Run ID<input name="id" type="number" min="1" required></label><label>Issue date<input name="date" type="date" required></label><label>Unique issuance review reference<input name="review_ref" maxlength="200" required></label><label><input name="attest" type="checkbox" value="confirmed" required> I reviewed every included line, the broker agreement and terms, all applicable taxes and premiums, and any excluded work. This run may be issued without additional adjustments.</label><button>Issue reviewed invoices</button></form>
 <form method="post" action="/broker-billing-cancel"><label>Unissued run ID<input name="id" type="number" min="1" required></label><label>Cancellation reason<input name="reason" maxlength="300" required></label><button>Cancel unissued run</button></form>"#);
 }else{h.push_str("<p>Broker billing writes are disabled by server configuration.</p>")}
 h.push_str("<div class='tablewrap'><table><thead><tr><th>Run</th><th>Broker</th><th>Start</th><th>End</th><th>Term days</th><th>Drafts</th><th>Total ($)</th><th>Status</th><th>Issued</th><th>Due</th><th>Review</th></tr></thead><tbody>");
 h.push_str(&rows(c,"SELECT CAST(r.id AS TEXT),r.company_name,r.period_start,r.period_end,CAST(r.terms_days AS TEXT),CAST(COUNT(i.draft_id) AS TEXT),printf('%d.%02d',COALESCE(SUM(i.amount_cents),0)/100,COALESCE(SUM(i.amount_cents),0)%100),CASE WHEN x.run_id IS NOT NULL THEN 'Issued' WHEN z.run_id IS NOT NULL THEN 'Cancelled' ELSE 'Prepared' END,COALESCE(x.issued_date,''),COALESCE(x.due_date,''),COALESCE(x.review_ref,z.reason,r.review_ref) FROM broker_billing_runs r LEFT JOIN broker_billing_items i ON i.run_id=r.id LEFT JOIN broker_billing_issues x ON x.run_id=r.id LEFT JOIN broker_billing_cancels z ON z.run_id=r.id GROUP BY r.id ORDER BY r.id DESC LIMIT 100").map_err(err)?.join(""));
 h.push_str("</tbody></table></div><h3>Run lines (latest 100 runs)</h3><div class='tablewrap'><table><thead><tr><th>Run</th><th>Draft</th><th>Time</th><th>Work date</th><th>Minutes</th><th>Amount ($)</th><th>Issued invoice</th></tr></thead><tbody>");
 h.push_str(&rows(c,"SELECT CAST(i.run_id AS TEXT),CAST(i.draft_id AS TEXT),CAST(i.timesheet_id AS TEXT),i.work_date,CAST(i.minutes AS TEXT),printf('%d.%02d',i.amount_cents/100,i.amount_cents%100),COALESCE(v.reference,'') FROM broker_billing_items i LEFT JOIN issued_invoices v ON v.draft_id=i.draft_id AND v.reference='BR-'||i.run_id||'-'||i.draft_id WHERE i.run_id IN (SELECT id FROM broker_billing_runs ORDER BY id DESC LIMIT 100) ORDER BY i.run_id DESC,i.draft_id").map_err(err)?.join(""));
 h.push_str("</tbody></table></div>");Ok(())
}

#[cfg(test)]mod tests{
 use super::*;
 #[test]fn prepare_issue_and_cancel(){
  let mut c=Connection::open_in_memory().unwrap();crate::init(&c).unwrap();init(&c).unwrap();init(&c).unwrap();
  c.execute_batch("INSERT INTO companies VALUES(1,'Broker','Broker');INSERT INTO company_profiles(company_id,contact,email,phone,payment_days,agreement_ref,notes) VALUES(1,'','','',30,'agreement','');
  INSERT INTO candidates VALUES(1,'Worker','');INSERT INTO jobs VALUES(1,1,'Job','GA','1099');INSERT INTO submissions(id,job_id,candidate_id,stage) VALUES(1,1,1,'Selected');INSERT INTO placements(id,submission_id) VALUES(1,1);
  INSERT INTO timesheets(id,placement_id,work_date,minutes,bill_cents,status,review_ref) VALUES(1,1,'2020-01-01',480,5000,'Approved','time1'),(2,1,'2020-01-02',60,5000,'Approved','time2'),(3,1,'2020-01-03',60,5000,'Submitted','');
  ").unwrap();
  c.execute(CREATE_RUN,params![1,"2020-01-01","2020-01-03","run1"]).unwrap();
  assert_eq!(c.execute(DRAFTS,[1]).unwrap(),2);assert_eq!(c.execute(ITEMS,[1]).unwrap(),2);
  assert!(c.execute("INSERT INTO issued_invoices(draft_id,company_name,amount_cents,issued_date,due_date,reference) VALUES(1,'Broker',40000,'2020-01-04','2020-02-03','manual')",[]).is_err());
  c.execute(CREATE_RUN,params![1,"2020-01-01","2020-01-03","run2"]).unwrap();assert_eq!(c.execute(ITEMS,[2]).unwrap(),0);
  c.execute("INSERT INTO broker_billing_cancels(run_id,reason) VALUES(1,'review again')",[]).unwrap();
  assert!(c.execute(ISSUE_RUN,params![1,"2020-01-04","blocked"]).is_err());
  assert_eq!(c.execute(ITEMS,[2]).unwrap(),2);
  let tx=c.transaction().unwrap();
  assert_eq!(tx.execute(ISSUE_RUN,params![2,"2020-01-04","issue"]).unwrap(),1);
  assert_eq!(tx.execute(ISSUE_LINES,[2]).unwrap(),2);tx.commit().unwrap();
  assert_eq!(c.query_row("SELECT SUM(amount_cents) FROM issued_invoices",[],|r|r.get::<_,i64>(0)).unwrap(),45000);
  assert_eq!(c.query_row("SELECT due_date FROM issued_invoices WHERE reference='BR-2-1'",[],|r|r.get::<_,String>(0)).unwrap(),"2020-02-03");
  assert!(c.execute("INSERT INTO broker_billing_cancels(run_id,reason) VALUES(2,'already issued')",[]).is_err());
  assert!(c.execute("DELETE FROM broker_billing_items",[]).is_err());
  assert!(c.execute(ISSUE_LINES,[2]).is_err());
 }
}

