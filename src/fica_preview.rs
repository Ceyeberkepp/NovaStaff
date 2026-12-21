//! Federal FICA review estimates, not a payroll run. Pay-date-year rules only.
use axum::{extract::{State,Form},http::StatusCode,response::Redirect};
use rusqlite::{Connection,OptionalExtension,TransactionBehavior,params};
use serde::Deserialize;
use crate::{Db,Err,bad,err,valid,valid_date,rows};

const SCHEMA:&str="CREATE TABLE IF NOT EXISTS w2_fica_previews(
 id INTEGER PRIMARY KEY, gross_preview_id INTEGER NOT NULL REFERENCES w2_gross_previews(id),
 pay_date TEXT NOT NULL, tax_year INTEGER NOT NULL CHECK(tax_year IN (2026,2027)),
 rule_version TEXT NOT NULL, ss_wage_base_cents INTEGER NOT NULL CHECK(ss_wage_base_cents>0),
 gross_cents INTEGER NOT NULL CHECK(gross_cents>0),
 ss_ytd_before_cents INTEGER NOT NULL CHECK(ss_ytd_before_cents>=0),
 medicare_ytd_before_cents INTEGER NOT NULL CHECK(medicare_ytd_before_cents>=0),
 ss_taxable_cents INTEGER NOT NULL CHECK(ss_taxable_cents BETWEEN 0 AND gross_cents),
 additional_taxable_cents INTEGER NOT NULL CHECK(additional_taxable_cents BETWEEN 0 AND gross_cents),
 employee_ss_cents INTEGER NOT NULL CHECK(employee_ss_cents>=0),
 employer_ss_cents INTEGER NOT NULL CHECK(employer_ss_cents=employee_ss_cents),
 employee_medicare_cents INTEGER NOT NULL CHECK(employee_medicare_cents>=0),
 employer_medicare_cents INTEGER NOT NULL CHECK(employer_medicare_cents=employee_medicare_cents),
 additional_employee_medicare_cents INTEGER NOT NULL CHECK(additional_employee_medicare_cents>=0),
 ytd_evidence_ref TEXT NOT NULL, review_ref TEXT NOT NULL UNIQUE,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
 CREATE INDEX IF NOT EXISTS w2_fica_gross_idx ON w2_fica_previews(gross_preview_id,id);
 CREATE TRIGGER IF NOT EXISTS w2_fica_no_update BEFORE UPDATE ON w2_fica_previews BEGIN SELECT RAISE(ABORT,'Historical tax estimate'); END;
 CREATE TRIGGER IF NOT EXISTS w2_fica_no_delete BEFORE DELETE ON w2_fica_previews BEGIN SELECT RAISE(ABORT,'Historical tax estimate'); END;";
pub fn init(c:&Connection)->rusqlite::Result<()>{c.execute_batch(SCHEMA)}
fn enabled()->bool{std::env::var("NOVASTAFF_FICA_PREVIEW").ok().as_deref()==Some("1")}
const VERSION:&str="federal-fica-2026-2027-v1";
const ADDITIONAL_THRESHOLD:i64=20_000_000;
const MAX_CENTS:i64=1_000_000_000_000;
fn wage_base(year:i64)->Option<i64>{
 // IRS Pub. 15 (2026), SSA Contribution and Benefit Base (2027).
 match year{2026=>Some(18_450_000),2027=>Some(19_230_000),_=>None}
}
#[derive(Debug,PartialEq,Eq)]
struct Fica{base:i64,ss_taxable:i64,additional_taxable:i64,ss:i64,medicare:i64,additional:i64}
fn rounded(amount:i64,bps:i64)->i64{((i128::from(amount)*i128::from(bps)+5000)/10000) as i64}
fn calculate(year:i64,gross:i64,ss_ytd:i64,medicare_ytd:i64)->Option<Fica>{
 let base=wage_base(year)?;
 if !(1..=MAX_CENTS).contains(&gross)||!(0..=MAX_CENTS).contains(&ss_ytd)||!(0..=MAX_CENTS).contains(&medicare_ytd){return None}
 // Prior amounts reflect this employer's reviewed calendar-year wages before this payment.
 let ss_taxable=gross.min((base-ss_ytd).max(0));
 let additional_taxable=gross-(ADDITIONAL_THRESHOLD-medicare_ytd).max(0).min(gross);
 Some(Fica{base,ss_taxable,additional_taxable,ss:rounded(ss_taxable,620),medicare:rounded(gross,145),additional:rounded(additional_taxable,90)})
}
fn parse_cents(s:&str)->Option<i64>{
 let (whole,frac)=s.split_once('.').unwrap_or((s,""));
 if whole.is_empty()||!whole.bytes().all(|b|b.is_ascii_digit())||frac.len()>2||!frac.bytes().all(|b|b.is_ascii_digit()){return None}
 let n=whole.parse::<i64>().ok()?.checked_mul(100)?.checked_add(if frac.is_empty(){0}else{frac.parse::<i64>().ok()?*if frac.len()==1{10}else{1}})?;
 if (0..=MAX_CENTS).contains(&n){Some(n)}else{None}
}
#[derive(Deserialize)]pub struct Preview{gross_id:i64,pay_date:String,ss_ytd:String,medicare_ytd:String,ytd_ref:String,review_ref:String,attest:Option<String>}
pub async fn create(State(db):State<Db>,Form(f):Form<Preview>)->Result<Redirect,Err>{
 if !enabled(){return Err((StatusCode::SERVICE_UNAVAILABLE,"FICA previews are disabled".into()))}
 if f.gross_id<=0||!valid_date(&f.pay_date)||!valid(&f.ytd_ref,200)||!valid(&f.review_ref,200)||f.attest.as_deref()!=Some("verified"){return Err(bad())}
 let year=f.pay_date[..4].parse::<i64>().map_err(|_|bad())?;
 if wage_base(year).is_none(){return Err((StatusCode::BAD_REQUEST,"No reviewed FICA rules for the selected payment year".into()))}
 let ss_ytd=parse_cents(&f.ss_ytd).ok_or_else(bad)?;
 let medicare_ytd=parse_cents(&f.medicare_ytd).ok_or_else(bad)?;
 let mut c=db.lock().map_err(|_|bad())?;
 let tx=c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(err)?;
 let(gross,week_end)=tx.query_row("SELECT gross_cents,week_end FROM w2_gross_previews WHERE id=?1",[f.gross_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?))).optional().map_err(err)?.ok_or_else(bad)?;
 if f.pay_date<week_end{return Err((StatusCode::BAD_REQUEST,"Payment date must be on or after the workweek end".into()))}
 let result=calculate(year,gross,ss_ytd,medicare_ytd).ok_or_else(bad)?;
 tx.execute("INSERT INTO w2_fica_previews(gross_preview_id,pay_date,tax_year,rule_version,ss_wage_base_cents,gross_cents,ss_ytd_before_cents,medicare_ytd_before_cents,ss_taxable_cents,additional_taxable_cents,employee_ss_cents,employer_ss_cents,employee_medicare_cents,employer_medicare_cents,additional_employee_medicare_cents,ytd_evidence_ref,review_ref) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?11,?12,?12,?13,?14,?15)",params![f.gross_id,f.pay_date,year,VERSION,result.base,gross,ss_ytd,medicare_ytd,result.ss_taxable,result.additional_taxable,result.ss,result.medicare,result.additional,f.ytd_ref.trim(),f.review_ref.trim()]).map_err(|_|(StatusCode::CONFLICT,"Could not save estimate; use a unique review reference".into()))?;
 tx.commit().map_err(err)?;
 Ok(Redirect::to("/#payroll"))
}
pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
 h.push_str(r#"<h2>Federal FICA tax preview</h2><p>Estimate Social Security, Medicare and additional employee Medicare withholding for a reviewed W-2 gross-pay preview. Supports 2026 and 2027 payment dates only. This is not net pay or a tax filing; federal and state income tax, FUTA, SUTA, exemptions, benefits and adjustments are excluded. Each record is a separate historical estimate, not an amount owed or a year-to-date ledger. Do not sum estimates.</p><p>Rule sources: <a href="https://www.irs.gov/taxtopics/tc751" target="_blank" rel="noopener noreferrer">IRS FICA guidance</a> and <a href="https://www.ssa.gov/oact/COLA/cbb.html" target="_blank" rel="noopener noreferrer">SSA annual wage bases</a>.</p>"#);
 if enabled(){
 h.push_str(r#"<form method="post" action="/w2-fica-preview"><label>Gross-pay preview ID <input name="gross_id" type="number" min="1" required></label><label>Expected payment date <input name="pay_date" type="date" min="2026-01-01" max="2027-12-31" required></label><label>Prior calendar-year Social Security-covered wages ($), before this payment <input name="ss_ytd" inputmode="decimal" required></label><label>Prior calendar-year Medicare-covered wages ($), before this payment <input name="medicare_ytd" inputmode="decimal" required></label><label>Independent YTD payroll evidence reference <input name="ytd_ref" maxlength="200" required></label><label>Unique review reference <input name="review_ref" maxlength="200" required></label><label><input type="checkbox" name="attest" value="verified" required> I verified this exact gross preview represents one wage payment, all its gross wages are subject to ordinary Social Security and Medicare before statutory limits, the prior wages are complete for this employer and this pay-date calendar year, and no special exemptions, adjustments or successor-employer rules apply.</label><button>Save FICA estimate</button></form>"#);
 }else{h.push_str("<p>Creating FICA estimates is disabled by server configuration.</p>");}
 h.push_str("<div class='tablewrap'><table><thead><tr><th>ID</th><th>Gross preview</th><th>Worker</th><th>Pay date</th><th>Gross ($)</th><th>Prior SS wages ($)</th><th>Prior Medicare wages ($)</th><th>Employee SS ($)</th><th>Employer SS ($)</th><th>Employee Medicare ($)</th><th>Employer Medicare ($)</th><th>Additional employee Medicare ($)</th><th>YTD evidence</th><th>Review</th><th>Rule</th></tr></thead><tbody>");
 h.push_str(&rows(c,"SELECT CAST(f.id AS TEXT),CAST(f.gross_preview_id AS TEXT),p.worker_name,f.pay_date,printf('%d.%02d',f.gross_cents/100,f.gross_cents%100),printf('%d.%02d',f.ss_ytd_before_cents/100,f.ss_ytd_before_cents%100),printf('%d.%02d',f.medicare_ytd_before_cents/100,f.medicare_ytd_before_cents%100),printf('%d.%02d',f.employee_ss_cents/100,f.employee_ss_cents%100),printf('%d.%02d',f.employer_ss_cents/100,f.employer_ss_cents%100),printf('%d.%02d',f.employee_medicare_cents/100,f.employee_medicare_cents%100),printf('%d.%02d',f.employer_medicare_cents/100,f.employer_medicare_cents%100),printf('%d.%02d',f.additional_employee_medicare_cents/100,f.additional_employee_medicare_cents%100),f.ytd_evidence_ref,f.review_ref,f.rule_version FROM w2_fica_previews f JOIN w2_gross_previews p ON p.id=f.gross_preview_id ORDER BY f.id DESC LIMIT 100").map_err(err)?.join(""));
 h.push_str("</tbody></table></div>");Ok(())
}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn standard(){assert_eq!(calculate(2026,100000,0,0),Some(Fica{base:18450000,ss_taxable:100000,additional_taxable:0,ss:6200,medicare:1450,additional:0}));}
 #[test]fn crossing(){let x=calculate(2026,100000,18400000,19950000).unwrap();assert_eq!((x.ss_taxable,x.ss,x.additional_taxable,x.additional),(50000,3100,50000,450));}
 #[test]fn above(){let x=calculate(2027,100000,20000000,21000000).unwrap();assert_eq!((x.ss,x.medicare,x.additional),(0,1450,900));}
 #[test]fn calendar_year(){assert_eq!(calculate(2027,100000,19200000,19200000).unwrap().ss,1860);assert!(calculate(2028,100000,0,0).is_none());}
 #[test]fn invalid(){assert!(calculate(2026,0,0,0).is_none());assert!(calculate(2026,100,-1,0).is_none());assert_eq!(parse_cents("184500.05"),Some(18450005));assert_eq!(parse_cents("0"),Some(0));assert_eq!(parse_cents("1.001"),None);}
 #[test]fn immutable(){let c=Connection::open_in_memory().unwrap();crate::init(&c).unwrap();crate::native_payroll::init(&c).unwrap();init(&c).unwrap();init(&c).unwrap();
 c.execute_batch("INSERT INTO candidates(id,name,skills) VALUES(1,'Example',''); INSERT INTO w2_gross_previews(worker_id,worker_name,week_start,week_end,rate_cents,regular_minutes,overtime_minutes,gross_cents,review_ref) VALUES(1,'Example','2026-01-01','2026-01-07',2500,2400,0,100000,'gross'); INSERT INTO w2_fica_previews(gross_preview_id,pay_date,tax_year,rule_version,ss_wage_base_cents,gross_cents,ss_ytd_before_cents,medicare_ytd_before_cents,ss_taxable_cents,additional_taxable_cents,employee_ss_cents,employer_ss_cents,employee_medicare_cents,employer_medicare_cents,additional_employee_medicare_cents,ytd_evidence_ref,review_ref) VALUES(1,'2026-01-09',2026,'test',18450000,100000,0,0,100000,0,6200,6200,1450,1450,0,'ytd','review');").unwrap();
 assert!(c.execute("UPDATE w2_fica_previews SET employee_ss_cents=0",[]).is_err());assert!(c.execute("DELETE FROM w2_fica_previews",[]).is_err());}
}
