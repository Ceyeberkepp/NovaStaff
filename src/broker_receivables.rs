//! Collections review for issued broker runs; invoice payments remain the source of truth.
use axum::{extract::{State, Form}, Extension, response::Redirect, http::StatusCode};
use rusqlite::{Connection, TransactionBehavior, params};
use serde::Deserialize;
use crate::{Db, Err, bad, err, valid, valid_date, rows, admin_settings::{self, AdminActor}};

pub fn init(c: &Connection) -> rusqlite::Result<()> {
    c.execute_batch("CREATE VIEW IF NOT EXISTS broker_run_balances AS
      SELECT r.id, r.company_name, x.issued_date, x.due_date,
             COUNT(v.id) AS invoice_count, SUM(v.amount_cents) AS billed,
             SUM(COALESCE(p.paid,0)) AS paid,
             SUM(v.amount_cents-COALESCE(p.paid,0)) AS balance
      FROM broker_billing_runs r JOIN broker_billing_issues x ON x.run_id=r.id
      JOIN broker_billing_items i ON i.run_id=r.id
      JOIN issued_invoices v ON v.draft_id=i.draft_id AND v.reference='BR-'||r.id||'-'||i.draft_id
      LEFT JOIN (SELECT invoice_id,SUM(amount_cents) AS paid FROM invoice_payments GROUP BY invoice_id) p ON p.invoice_id=v.id
      GROUP BY r.id HAVING COUNT(v.id)=(SELECT COUNT(*) FROM broker_billing_items WHERE run_id=r.id);
      CREATE TABLE IF NOT EXISTS broker_run_followups (
        id INTEGER PRIMARY KEY, run_id INTEGER NOT NULL REFERENCES broker_billing_issues(run_id),
        action TEXT NOT NULL CHECK(action IN ('Reminder prepared','Contacted externally','Disputed','Follow-up scheduled')),
        note TEXT NOT NULL CHECK(length(trim(note)) BETWEEN 1 AND 500),
        next_date TEXT NOT NULL DEFAULT '', actor TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
      CREATE INDEX IF NOT EXISTS broker_run_followups_latest ON broker_run_followups(run_id,id);
      CREATE TRIGGER IF NOT EXISTS broker_run_followups_no_update BEFORE UPDATE ON broker_run_followups
        BEGIN SELECT RAISE(ABORT,'Follow-up history is immutable'); END;
      CREATE TRIGGER IF NOT EXISTS broker_run_followups_no_delete BEFORE DELETE ON broker_run_followups
        BEGIN SELECT RAISE(ABORT,'Follow-up history is immutable'); END;")
}

#[derive(Deserialize)]
pub struct Followup { id: i64, action: String, note: String, next_date: String }

pub async fn save(State(db): State<Db>, Extension(actor): Extension<AdminActor>, Form(f): Form<Followup>) -> Result<Redirect,Err> {
    if f.id<=0 || !valid(&f.note,500)
        || !matches!(f.action.as_str(),"Reminder prepared"|"Contacted externally"|"Disputed"|"Follow-up scheduled")
        || (!f.next_date.is_empty() && !valid_date(&f.next_date))
        || (f.action=="Follow-up scheduled" && f.next_date.is_empty()) { return Err(bad()); }
    let mut c=db.lock().map_err(|_|bad())?;
    let tx=c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(err)?;
    if tx.execute("INSERT INTO broker_run_followups(run_id,action,note,next_date,actor)
                   SELECT id,?2,?3,?4,?5 FROM broker_run_balances WHERE id=?1 AND balance>0",
                  params![f.id,f.action,f.note.trim(),f.next_date,actor.0]).map_err(err)?!=1 {
        return Err((StatusCode::CONFLICT,"Run must be issued with an outstanding balance".into()));
    }
    admin_settings::record(&tx,&actor,"Recorded broker billing follow-up",&format!("run {} / follow-up {}",f.id,tx.last_insert_rowid())).map_err(err)?;
    tx.commit().map_err(err)?;
    Ok(Redirect::to("/#broker-receivables"))
}

pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
    h.push_str(r#"<section class="workspace" id="broker-receivables"><h2>Broker collections</h2>
    <p>Issued broker billing runs grouped from existing invoices and recorded receipts. Record receipts against their actual invoice IDs in Accounts receivable. Follow-ups are internal records; no messages or payments are sent.</p>
    <div class="tablewrap"><table><tr><th>Run ID</th><th>Broker</th><th>Invoices</th><th>Due date</th><th>Billed ($)</th><th>Received ($)</th><th>Outstanding ($)</th><th>Next action</th><th>Status</th></tr>"#);
    h.push_str(&rows(c,"SELECT CAST(b.id AS TEXT),company_name,CAST(invoice_count AS TEXT),due_date,
        printf('%d.%02d',billed/100,billed%100),printf('%d.%02d',paid/100,paid%100),printf('%d.%02d',balance/100,balance%100),
        CASE WHEN balance=0 THEN 'Closed' ELSE COALESCE((SELECT NULLIF(next_date,'') FROM broker_run_followups WHERE run_id=b.id ORDER BY id DESC LIMIT 1),'Not scheduled') END,
        CASE WHEN balance=0 THEN 'Paid' WHEN due_date<date('now') THEN 'Overdue' WHEN due_date=date('now') THEN 'Due today' ELSE 'Open' END
        FROM broker_run_balances b ORDER BY (balance=0),due_date,b.id").map_err(err)?.join(""));
    h.push_str(r#"</table></div><form method="post" action="/broker-run-followup">
        <label>Run ID<input name="id" type="number" min="1" required></label>
        <label>Action<select name="action"><option>Reminder prepared</option><option>Contacted externally</option><option>Disputed</option><option>Follow-up scheduled</option></select></label>
        <label>Note<input name="note" maxlength="500" required></label>
        <label>Next follow-up<input name="next_date" type="date"></label><button>Record action</button></form>
        <h3>Follow-up history</h3><div class="tablewrap"><table><tr><th>Run</th><th>Action</th><th>Note</th><th>Next date</th><th>Recorded by</th><th>Recorded UTC</th></tr>"#);
    h.push_str(&rows(c,"SELECT CAST(run_id AS TEXT),action,note,next_date,actor,created_at FROM broker_run_followups ORDER BY id DESC LIMIT 100").map_err(err)?.join(""));
    h.push_str("</table></div></section>"); Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture()->Connection{
        let c=Connection::open_in_memory().unwrap();
        crate::init(&c).unwrap(); crate::broker_billing::init(&c).unwrap(); admin_settings::init(&c).unwrap(); init(&c).unwrap(); init(&c).unwrap();
        c.execute_batch("INSERT INTO companies VALUES(1,'Broker','Broker');
        INSERT INTO jobs VALUES(1,1,'Job','GA','1099'); INSERT INTO candidates VALUES(1,'Worker','');
        INSERT INTO submissions(id,job_id,candidate_id,stage) VALUES(1,1,1,'Selected'); INSERT INTO placements(id,submission_id) VALUES(1,1);
        INSERT INTO timesheets(id,placement_id,work_date,minutes,bill_cents,status,review_ref) VALUES(1,1,'2020-01-01',60,10000,'Approved','A'),(2,1,'2020-01-02',60,20000,'Approved','B');
        INSERT INTO invoice_drafts(id,timesheet_id,amount_cents) VALUES(1,1,10000),(2,2,20000);
        INSERT INTO broker_billing_runs(id,company_id,company_name,period_start,period_end,terms_days,agreement_ref,review_ref) VALUES(1,1,'Broker','2020-01-01','2020-01-02',30,'A','R'),(2,1,'Broker','2020-01-01','2020-01-02',30,'A','R2');
        INSERT INTO broker_billing_items VALUES(1,1,1,'2020-01-01',60,10000,10000),(1,2,2,'2020-01-02',60,20000,20000);
        INSERT INTO broker_billing_issues(run_id,issued_date,due_date,review_ref) VALUES(1,'2020-01-03','2020-02-02','I');
        INSERT INTO issued_invoices(id,draft_id,company_name,amount_cents,issued_date,due_date,reference) VALUES(1,1,'Broker',10000,'2020-01-03','2020-02-02','BR-1-1'),(2,2,'Broker',20000,'2020-01-03','2020-02-02','BR-1-2');
        INSERT INTO invoice_payments(invoice_id,amount_cents,received_date,reference) VALUES(1,2000,'2020-01-04','P1'),(1,3000,'2020-01-05','P2'),(2,10000,'2020-01-05','P3');").unwrap(); c
    }
    #[test] fn reconciles_multiple_receipts_without_multiplying_invoices(){
        let c=fixture();
        assert_eq!(c.query_row("SELECT billed,paid,balance,invoice_count FROM broker_run_balances",[],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?,r.get::<_,i64>(3)?))).unwrap(),(30000,15000,15000,2));
        assert_eq!(c.query_row("SELECT count(*) FROM broker_run_balances",[],|r|r.get::<_,i64>(0)).unwrap(),1);
        let mut h=String::new();render(&c,&mut h).unwrap();assert!(h.contains("150.00")&&h.contains("Overdue"));
    }
    #[tokio::test] async fn records_audit_and_blocks_unissued_and_paid(){
        let db=std::sync::Arc::new(std::sync::Mutex::new(fixture())); let actor=AdminActor("reviewer".into());
        let form=|id,date:&str|Followup{id,action:"Follow-up scheduled".into(),note:"Called <broker>".into(),next_date:date.into()};
        assert!(save(State(db.clone()),Extension(actor.clone()),Form(form(2,"2027-01-01"))).await.is_err());
        assert!(save(State(db.clone()),Extension(actor.clone()),Form(form(1,""))).await.is_err());
        assert!(save(State(db.clone()),Extension(actor.clone()),Form(form(1,"2027-01-01"))).await.is_ok());
        {let c=db.lock().unwrap();let mut h=String::new();render(&c,&mut h).unwrap();assert!(h.contains("Called &lt;broker&gt;"));
        assert!(c.execute("DELETE FROM broker_run_followups",[]).is_err());
        c.execute_batch("INSERT INTO invoice_payments(invoice_id,amount_cents,received_date,reference) VALUES(1,5000,'2020-01-06','F1'),(2,10000,'2020-01-06','F2');").unwrap();}
        assert!(save(State(db.clone()),Extension(actor),Form(form(1,"2027-02-01"))).await.is_err());
        let c=db.lock().unwrap();assert_eq!(c.query_row("SELECT count(*) FROM administration_audit",[],|r|r.get::<_,i64>(0)).unwrap(),1);
        let mut h=String::new();render(&c,&mut h).unwrap();assert!(h.contains("<td>Paid</td>"));
    }
}
