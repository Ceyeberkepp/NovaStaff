//! Persisted, balanced two-account journal; reviewed posting only, not a complete accounting system.
use axum::{extract::{State,Form},http::StatusCode,response::Redirect};
use rusqlite::{Connection,TransactionBehavior,params};
use serde::Deserialize;
use crate::{Db,Err,bad,err,valid,valid_date,rows};
const SCHEMA:&str="CREATE TABLE IF NOT EXISTS gl_accounts(code TEXT PRIMARY KEY,name TEXT NOT NULL,kind TEXT NOT NULL CHECK(kind IN ('Asset','Liability','Equity','Revenue','Expense')));
 INSERT OR IGNORE INTO gl_accounts VALUES
 ('1000','Cash / bank clearing','Asset'),('1100','Accounts receivable','Asset'),('1200','Other assets','Asset'),
 ('2000','Accounts payable','Liability'),('2100','Payroll liabilities','Liability'),('2200','Taxes payable','Liability'),
 ('3000','Owner equity','Equity'),('3100','Opening balance equity','Equity'),('4000','Staffing revenue','Revenue'),
 ('5000','Contractor labor expense','Expense'),('5100','Wage expense','Expense'),('5200','Employer payroll tax expense','Expense'),('6000','Operating expenses','Expense');
 CREATE TABLE IF NOT EXISTS gl_entries(
 id INTEGER PRIMARY KEY,entry_date TEXT NOT NULL,source_kind TEXT NOT NULL CHECK(source_kind IN ('Invoice','Receipt','Expense','Contractor settlement','Manual','Reversal')),
 source_id INTEGER,source_ref TEXT NOT NULL,review_ref TEXT NOT NULL UNIQUE,description TEXT NOT NULL,
 debit_account TEXT NOT NULL REFERENCES gl_accounts(code),credit_account TEXT NOT NULL REFERENCES gl_accounts(code),
 amount_cents INTEGER NOT NULL CHECK(amount_cents>0 AND amount_cents<=1000000000000),
 reversal_of INTEGER UNIQUE REFERENCES gl_entries(id),created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 CHECK(debit_account!=credit_account),
 CHECK((source_kind IN ('Invoice','Receipt','Expense','Contractor settlement') AND source_id IS NOT NULL AND reversal_of IS NULL) OR
 (source_kind='Manual' AND source_id IS NULL AND reversal_of IS NULL) OR
 (source_kind='Reversal' AND source_id IS NULL AND reversal_of IS NOT NULL)),
 UNIQUE(source_kind,source_id));
 CREATE INDEX IF NOT EXISTS gl_entry_date ON gl_entries(entry_date,id);
 CREATE TRIGGER IF NOT EXISTS gl_entry_no_update BEFORE UPDATE ON gl_entries BEGIN SELECT RAISE(ABORT,'Posted entry is immutable'); END;
 CREATE TRIGGER IF NOT EXISTS gl_entry_no_delete BEFORE DELETE ON gl_entries BEGIN SELECT RAISE(ABORT,'Posted entry is immutable'); END;
 CREATE TRIGGER IF NOT EXISTS gl_reversal_guard BEFORE INSERT ON gl_entries WHEN NEW.source_kind='Reversal' AND NOT EXISTS(
 SELECT 1 FROM gl_entries e WHERE e.id=NEW.reversal_of AND e.source_kind!='Reversal' AND NEW.entry_date>=e.entry_date AND e.amount_cents=NEW.amount_cents AND e.debit_account=NEW.credit_account AND e.credit_account=NEW.debit_account)
 BEGIN SELECT RAISE(ABORT,'Invalid reversal'); END;
 CREATE TRIGGER IF NOT EXISTS gl_invoice_reversal_guard BEFORE INSERT ON gl_entries WHEN NEW.source_kind='Reversal' AND EXISTS(
 SELECT 1 FROM gl_entries e JOIN invoice_payments p ON p.invoice_id=e.source_id JOIN gl_entries r ON r.source_kind='Receipt' AND r.source_id=p.id
 WHERE e.id=NEW.reversal_of AND e.source_kind='Invoice' AND (NOT EXISTS(SELECT 1 FROM gl_entries v WHERE v.reversal_of=r.id) OR EXISTS(SELECT 1 FROM gl_entries v WHERE v.reversal_of=r.id AND v.entry_date>NEW.entry_date)))
 BEGIN SELECT RAISE(ABORT,'Reverse posted receipt entries first'); END;
 CREATE VIEW IF NOT EXISTS gl_source_candidates AS
 SELECT 'Invoice' AS source_kind,id AS source_id,issued_date AS entry_date,reference AS source_ref,'1100' AS debit_account,'4000' AS credit_account,amount_cents FROM issued_invoices
 UNION ALL SELECT 'Receipt',id,received_date,reference,'1000','1100',amount_cents FROM invoice_payments
 UNION ALL SELECT 'Expense',id,expense_date,reference,'6000','1000',amount_cents FROM operating_expenses
 UNION ALL SELECT 'Contractor settlement',s.payable_id,s.payment_date,s.evidence_ref,'5000','1000',s.amount_cents FROM contractor_settlements s JOIN contractor_payables p ON p.id=s.payable_id JOIN labor_costs l ON l.timesheet_id=p.timesheet_id AND l.cost_cents=s.amount_cents AND l.reference=s.evidence_ref;
 CREATE VIEW IF NOT EXISTS gl_lines AS
 SELECT id AS entry_id,entry_date,source_kind,source_ref,review_ref,description,debit_account AS account,amount_cents AS debit,0 AS credit FROM gl_entries
 UNION ALL SELECT id,entry_date,source_kind,source_ref,review_ref,description,credit_account,0,amount_cents FROM gl_entries;";
pub fn init(c:&Connection)->rusqlite::Result<()>{c.execute_batch(SCHEMA)}
fn enabled()->bool{std::env::var("NOVASTAFF_GENERAL_LEDGER").ok().as_deref()==Some("1")}
fn permit()->Result<(),Err>{if enabled(){Ok(())}else{Err((StatusCode::SERVICE_UNAVAILABLE,"Ledger posting disabled".into()))}}
fn conflict(s:&str)->Err{(StatusCode::CONFLICT,s.into())}
fn amount(s:&str)->Option<i64>{
 let(w,f)=s.split_once('.').unwrap_or((s,""));
 if w.is_empty()||!w.bytes().all(|b|b.is_ascii_digit())||f.len()>2||!f.bytes().all(|b|b.is_ascii_digit()){return None}
 let n=w.parse::<i64>().ok()?.checked_mul(100)?.checked_add(if f.is_empty(){0}else{f.parse::<i64>().ok()?*if f.len()==1{10}else{1}})?;
 if (1..=1_000_000_000_000).contains(&n){Some(n)}else{None}
}
const POST_SOURCE:&str="INSERT INTO gl_entries(entry_date,source_kind,source_id,source_ref,review_ref,description,debit_account,credit_account,amount_cents)
 SELECT c.entry_date,c.source_kind,c.source_id,c.source_ref,?3,?4,c.debit_account,c.credit_account,c.amount_cents FROM gl_source_candidates c
 WHERE c.source_kind=?1 AND c.source_id=?2 AND c.entry_date<=date('now')
 AND (c.source_kind!='Receipt' OR EXISTS(SELECT 1 FROM invoice_payments p JOIN gl_entries e ON e.source_kind='Invoice' AND e.source_id=p.invoice_id WHERE p.id=c.source_id AND e.entry_date<=c.entry_date AND NOT EXISTS(SELECT 1 FROM gl_entries v WHERE v.reversal_of=e.id)))";
#[derive(Deserialize)]pub struct Source{kind:String,id:i64,review_ref:String,description:String,attest:Option<String>}
pub async fn post_source(State(db):State<Db>,Form(f):Form<Source>)->Result<Redirect,Err>{
 permit()?;if f.id<=0||!matches!(f.kind.as_str(),"Invoice"|"Receipt"|"Expense"|"Contractor settlement")||!valid(&f.review_ref,200)||!valid(&f.description,500)||f.attest.as_deref()!=Some("confirmed"){return Err(bad())}
 let mut c=db.lock().map_err(|_|bad())?;let tx=c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(err)?;
 if tx.execute(POST_SOURCE,params![f.kind,f.id,f.review_ref.trim(),f.description.trim()]).map_err(|_|conflict("Source already posted or review reference already used"))?!=1{return Err(conflict("Source unavailable; post its invoice before a receipt and verify evidence"))}
 tx.commit().map_err(err)?;Ok(Redirect::to("/#accounting"))
}
#[derive(Deserialize)]pub struct Manual{date:String,debit:String,credit:String,amount:String,source_ref:String,review_ref:String,description:String,attest:Option<String>}
pub async fn manual(State(db):State<Db>,Form(f):Form<Manual>)->Result<Redirect,Err>{
 permit()?;let a=amount(&f.amount).ok_or_else(bad)?;
 if !valid_date(&f.date)||f.debit==f.credit||!valid(&f.source_ref,200)||!valid(&f.review_ref,200)||!valid(&f.description,500)||f.attest.as_deref()!=Some("confirmed"){return Err(bad())}
 let c=db.lock().map_err(|_|bad())?;
 if c.execute("INSERT INTO gl_entries(entry_date,source_kind,source_ref,review_ref,description,debit_account,credit_account,amount_cents) SELECT ?1,'Manual',?2,?3,?4,?5,?6,?7 WHERE ?1<=date('now')",params![f.date,f.source_ref.trim(),f.review_ref.trim(),f.description.trim(),f.debit,f.credit,a]).map_err(|_|conflict("Invalid accounts or duplicate review reference"))?!=1{return Err(bad())}
 Ok(Redirect::to("/#accounting"))
}
const REVERSE:&str="INSERT INTO gl_entries(entry_date,source_kind,source_ref,review_ref,description,debit_account,credit_account,amount_cents,reversal_of)
 SELECT ?2,'Reversal',source_ref,?3,?4,credit_account,debit_account,amount_cents,id FROM gl_entries WHERE id=?1 AND source_kind!='Reversal' AND ?2>=entry_date AND ?2<=date('now')";
#[derive(Deserialize)]pub struct Reverse{id:i64,date:String,review_ref:String,reason:String,attest:Option<String>}
pub async fn reverse(State(db):State<Db>,Form(f):Form<Reverse>)->Result<Redirect,Err>{
 permit()?;if f.id<=0||!valid_date(&f.date)||!valid(&f.review_ref,200)||!valid(&f.reason,500)||f.attest.as_deref()!=Some("confirmed"){return Err(bad())}
 let c=db.lock().map_err(|_|bad())?;
 if c.execute(REVERSE,params![f.id,f.date,f.review_ref.trim(),f.reason.trim()]).map_err(|_|conflict("Entry already reversed or related receipts still posted"))?!=1{return Err(bad())}
 Ok(Redirect::to("/#accounting"))
}
fn account_options(c:&Connection,h:&mut String)->Result<(),Err>{
 let mut q=c.prepare("SELECT code,name FROM gl_accounts ORDER BY code").map_err(err)?;
 let items=q.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?))).map_err(err)?;
 for item in items{let(code,name)=item.map_err(err)?;h.push_str(&format!("<option value='{}'>{} {}</option>",crate::escape(&code),crate::escape(&code),crate::escape(&name)));}
 Ok(())
}
pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
 h.push_str("<h2>Posted general ledger</h2><p>Separate from the operational journal above; do not combine their balances. Post only after accounting review. Invoices and receipts use receivables, paid expenses and verified contractor settlements use cash/expense accounts. Verify the recognition period and account mapping before posting. Payroll net payments, tax previews and manually recorded labor costs are not automatically posted. This is a limited two-account ledger, not a complete financial statement or tax book.</p>");
 if enabled(){
 h.push_str(r#"<form method="post" action="/gl-post-source"><label>Source type<select name="kind"><option>Invoice</option><option>Receipt</option><option>Expense</option><option>Contractor settlement</option></select></label><label>Source ID<input name="id" type="number" min="1" required></label><label>Unique posting review reference<input name="review_ref" maxlength="200" required></label><label>Description<input name="description" maxlength="500" required></label><label><input type="checkbox" name="attest" value="confirmed" required> I verified the source, date, amount and account mapping and that the transaction was not posted elsewhere in this ledger, including manual entries.</label><button>Post source entry</button></form>
 <form method="post" action="/gl-manual"><label>Accounting date<input name="date" type="date" required></label><label>Debit account<select name="debit">"#);
 account_options(c,h)?;h.push_str("</select></label><label>Credit account<select name='credit'>");account_options(c,h)?;
 h.push_str(r#"</select></label><label>Amount ($)<input name="amount" inputmode="decimal" required></label><label>External evidence reference<input name="source_ref" maxlength="200" required></label><label>Unique review reference<input name="review_ref" maxlength="200" required></label><label>Opening balance / adjustment description<input name="description" maxlength="500" required></label><label><input type="checkbox" name="attest" value="confirmed" required> I verified this is a balanced, authorized adjustment or opening-balance entry, not a duplicate of an operational source.</label><button>Post manual entry</button></form>
 <form method="post" action="/gl-reverse"><label>Original journal ID<input name="id" type="number" min="1" required></label><label>Reversal date<input name="date" type="date" required></label><label>Unique review reference<input name="review_ref" maxlength="200" required></label><label>Reason<input name="reason" maxlength="500" required></label><label><input name="attest" type="checkbox" value="confirmed" required> I verified the reversal and will reconcile any originating records separately.</label><button>Post reversal</button></form>"#);
 }else{h.push_str("<p>Posting is disabled by server configuration.</p>")}
 h.push_str("<h3>Unposted source records (latest 100)</h3><div class='tablewrap'><table><thead><tr><th>Source</th><th>ID</th><th>Date</th><th>Reference</th><th>Debit</th><th>Credit</th><th>Amount ($)</th></tr></thead><tbody>");
 h.push_str(&rows(c,"SELECT c.source_kind,CAST(c.source_id AS TEXT),c.entry_date,c.source_ref,c.debit_account,c.credit_account,printf('%d.%02d',c.amount_cents/100,c.amount_cents%100) FROM gl_source_candidates c WHERE NOT EXISTS(SELECT 1 FROM gl_entries e WHERE e.source_kind=c.source_kind AND e.source_id=c.source_id) ORDER BY c.entry_date DESC,c.source_kind,c.source_id DESC LIMIT 100").map_err(err)?.join(""));
 h.push_str("</tbody></table></div><h3>Posted trial balance (all dates)</h3><div class='tablewrap'><table><thead><tr><th>Account</th><th>Type</th><th>Debit activity</th><th>Credit activity</th><th>Debit balance</th><th>Credit balance</th></tr></thead><tbody>");
 {let mut q=c.prepare("SELECT a.code,a.name,a.kind,COALESCE(SUM(l.debit),0),COALESCE(SUM(l.credit),0) FROM gl_accounts a LEFT JOIN gl_lines l ON l.account=a.code GROUP BY a.code ORDER BY a.code").map_err(err)?;
 let it=q.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,i64>(3)?,r.get::<_,i64>(4)?))).map_err(err)?;
 let(mut d,mut cr)=(0i64,0i64);
 for item in it{let(code,name,kind,debit,credit)=item.map_err(err)?;let dbal=(debit-credit).max(0);let cbal=(credit-debit).max(0);d=d.checked_add(dbal).ok_or_else(bad)?;cr=cr.checked_add(cbal).ok_or_else(bad)?;
 h.push_str(&format!("<tr><td>{} {}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",crate::escape(&code),crate::escape(&name),crate::escape(&kind),crate::money(debit),crate::money(credit),crate::money(dbal),crate::money(cbal)));}
 h.push_str(&format!("<tr><td colspan='4'>Total balances{}</td><td>{}</td><td>{}</td></tr>",if d==cr{" (balanced)"}else{" (out of balance)"},crate::money(d),crate::money(cr)));}
 h.push_str("</tbody></table></div><h3>Posted journal history (latest 100 entries)</h3><div class='tablewrap'><table><thead><tr><th>ID</th><th>Date</th><th>Source</th><th>Source ID / reference</th><th>Debit</th><th>Credit</th><th>Amount ($)</th><th>Review</th><th>Record status</th><th>Description</th></tr></thead><tbody>");
 h.push_str(&rows(c,"SELECT CAST(e.id AS TEXT),e.entry_date,e.source_kind,COALESCE(CAST(e.source_id AS TEXT)||' / ','')||e.source_ref,e.debit_account,e.credit_account,printf('%d.%02d',e.amount_cents/100,e.amount_cents%100),e.review_ref,CASE WHEN e.reversal_of IS NOT NULL THEN 'Reversal of #'||e.reversal_of WHEN EXISTS(SELECT 1 FROM gl_entries v WHERE v.reversal_of=e.id) THEN 'Reversed' ELSE 'Posted' END,e.description FROM gl_entries e ORDER BY e.id DESC LIMIT 100").map_err(err)?.join(""));
 h.push_str("</tbody></table></div>");Ok(())
}
#[cfg(test)]mod tests{use super::*;#[test]fn parse(){assert_eq!(amount("100.01"),Some(10001));assert_eq!(amount("0"),None);assert_eq!(amount("1.001"),None);assert_eq!(amount("-1"),None);}}

#[cfg(test)]mod posting_tests{
 use super::*;
 #[test]fn source_and_reversals(){
 let c=Connection::open_in_memory().unwrap();crate::init(&c).unwrap();crate::native_payroll::init(&c).unwrap();crate::contractor_payables::init(&c).unwrap();init(&c).unwrap();init(&c).unwrap();
 c.execute_batch("INSERT INTO companies VALUES(1,'Broker','Broker');INSERT INTO candidates VALUES(1,'Test','');INSERT INTO jobs VALUES(1,1,'Job','GA','1099');INSERT INTO submissions(id,job_id,candidate_id,stage) VALUES(1,1,1,'Selected');INSERT INTO placements(id,submission_id) VALUES(1,1);
 INSERT INTO timesheets(id,placement_id,work_date,minutes,bill_cents,status,review_ref) VALUES(1,1,'2020-01-01',480,5000,'Approved','time1');
 INSERT INTO invoice_drafts(id,timesheet_id,amount_cents) VALUES(1,1,40000);
 INSERT INTO issued_invoices(id,draft_id,company_name,amount_cents,issued_date,due_date,reference) VALUES(1,1,'Broker',40000,'2020-01-02','2020-02-02','invoice');
 INSERT INTO invoice_payments(id,invoice_id,amount_cents,received_date,reference) VALUES(1,1,20000,'2020-01-08','receipt');
 INSERT INTO operating_expenses(id,expense_date,category,amount_cents,reference,description) VALUES(1,'2020-01-05','Software',1000,'expense','software');
 INSERT INTO contractor_payables(id,timesheet_id,worker_id,worker_name,placement_id,work_date,minutes,rate_cents,amount_cents,time_ref,classification_ref,agreement_ref,invoice_ref,w9_review_ref,review_ref) VALUES(1,1,1,'Test',1,'2020-01-01',480,2500,20000,'time','classification','agreement','contractor invoice','w9','payable');
 INSERT INTO contractor_settlements(payable_id,payment_date,amount_cents,evidence_ref) VALUES(1,'2020-01-10',20000,'paid');
 INSERT INTO labor_costs(timesheet_id,cost_cents,reference) VALUES(1,20000,'paid');").unwrap();
 let post=|kind:&str,reference:&str|c.execute(POST_SOURCE,params![kind,1,reference,"reviewed"]);
 assert_eq!(post("Receipt","r0").unwrap(),0);assert_eq!(post("Invoice","r1").unwrap(),1);assert_eq!(post("Receipt","r2").unwrap(),1);assert_eq!(post("Expense","r3").unwrap(),1);assert_eq!(post("Contractor settlement","r4").unwrap(),1);
 assert!(post("Invoice","dup").is_err());
 let reverse=|id:i64,date:&str,reference:&str|c.execute(REVERSE,params![id,date,reference,"correction"]);
 assert!(reverse(1,"2020-01-11","rev0").is_err());assert_eq!(reverse(2,"2020-01-12","rev1").unwrap(),1);
 assert!(reverse(1,"2020-01-11","rev2").is_err());assert_eq!(reverse(1,"2020-01-12","rev3").unwrap(),1);assert!(reverse(1,"2020-01-12","rev4").is_err());
 assert!(c.execute("DELETE FROM gl_entries",[]).is_err());
 assert_eq!(c.query_row("SELECT SUM(debit)-SUM(credit) FROM gl_lines",[],|r|r.get::<_,i64>(0)).unwrap(),0);
 }
}
