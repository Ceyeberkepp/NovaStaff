//! Human-reviewed state/model-specific evidence, not a legal determination.
use axum::{extract::{State,Form},response::Redirect};
use rusqlite::{Connection,params};
use serde::Deserialize;
use crate::{Db,Err,bad,err,valid,valid_date,rows};
const STATES:&[&str]=&["GA","TN","AL","FL"];
const MODELS:&[&str]=&["W-2","1099","C2C","Direct hire"];
const CATEGORIES:&[&str]=&["Business registration","Federal tax registration","Employer withholding","Unemployment insurance","Staffing license","Workers compensation","E-Verify","Local license","Worker classification"];
const STATUSES:&[&str]=&["Needs review","Pending","Evidence recorded","Not applicable - review recorded"];
const SCHEMA:&str="CREATE TABLE IF NOT EXISTS market_compliance_reviews(
 id INTEGER PRIMARY KEY,state TEXT NOT NULL CHECK(state IN ('GA','TN','AL','FL')),
 model TEXT NOT NULL CHECK(model IN ('W-2','1099','C2C','Direct hire')),
 category TEXT NOT NULL CHECK(category IN ('Business registration','Federal tax registration','Employer withholding','Unemployment insurance','Staffing license','Workers compensation','E-Verify','Local license','Worker classification')),
 status TEXT NOT NULL CHECK(status IN ('Needs review','Pending','Evidence recorded','Not applicable - review recorded')),
 owner TEXT NOT NULL CHECK(length(trim(owner)) BETWEEN 1 AND 100),
 reference TEXT NOT NULL, notes TEXT NOT NULL CHECK(length(trim(notes)) BETWEEN 1 AND 1000),
 next_review TEXT NOT NULL, expires_on TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 CHECK(status NOT IN ('Evidence recorded','Not applicable - review recorded') OR length(trim(reference))>0),
 CHECK(status!='Not applicable - review recorded' OR expires_on IS NULL));
 CREATE INDEX IF NOT EXISTS market_review_scope ON market_compliance_reviews(state,model,category,id DESC);
 CREATE TRIGGER IF NOT EXISTS market_review_immutable_update BEFORE UPDATE ON market_compliance_reviews BEGIN SELECT RAISE(ABORT,'Append a new review instead'); END;
 CREATE TRIGGER IF NOT EXISTS market_review_immutable_delete BEFORE DELETE ON market_compliance_reviews BEGIN SELECT RAISE(ABORT,'Append a new review instead'); END;
 CREATE VIEW IF NOT EXISTS market_compliance_current AS
 WITH states(state) AS (VALUES('GA'),('TN'),('AL'),('FL')),
 models(model) AS (VALUES('W-2'),('1099'),('C2C'),('Direct hire')),
 categories(category) AS (VALUES('Business registration'),('Federal tax registration'),('Employer withholding'),('Unemployment insurance'),('Staffing license'),('Workers compensation'),('E-Verify'),('Local license'),('Worker classification'))
 SELECT st.state,mo.model,ca.category,r.id AS review_id,COALESCE(r.status,'Unreviewed') AS status,r.owner,r.reference,r.notes,r.next_review,r.expires_on,
 CASE WHEN r.id IS NULL THEN 'Unreviewed'
 WHEN r.expires_on IS NOT NULL AND r.expires_on<date('now') THEN 'Expired'
 WHEN r.next_review<=date('now') THEN 'Review due'
 WHEN r.status IN ('Needs review','Pending') THEN r.status
 WHEN r.next_review<=date('now','+30 days') OR (r.expires_on IS NOT NULL AND r.expires_on<=date('now','+30 days')) THEN 'Due soon'
 ELSE 'Current evidence' END AS attention
 FROM states st CROSS JOIN models mo CROSS JOIN categories ca LEFT JOIN market_compliance_reviews r
 ON r.id=(SELECT x.id FROM market_compliance_reviews x WHERE x.state=st.state AND x.model=mo.model AND x.category=ca.category ORDER BY x.id DESC LIMIT 1);";
pub fn init(c:&Connection)->rusqlite::Result<()>{c.execute_batch(SCHEMA)}
#[derive(Deserialize)]pub struct Review{state:String,model:String,category:String,status:String,owner:String,reference:String,notes:String,next_review:String,expires_on:String}
pub async fn record(State(db):State<Db>,Form(f):Form<Review>)->Result<Redirect,Err>{
 if !STATES.contains(&f.state.as_str())||!MODELS.contains(&f.model.as_str())||!CATEGORIES.contains(&f.category.as_str())||!STATUSES.contains(&f.status.as_str())||!valid(&f.owner,100)||!valid(&f.notes,1000)||f.reference.len()>300||!valid_date(&f.next_review){return Err(bad())}
 if matches!(f.status.as_str(),"Evidence recorded"|"Not applicable - review recorded")&&!valid(&f.reference,300){return Err(bad())}
 let expiry=if f.expires_on.is_empty(){None}else{
  if !valid_date(&f.expires_on)||f.status=="Not applicable - review recorded"{return Err(bad())}
  Some(f.expires_on.as_str())
 };
 let c=db.lock().map_err(|_|bad())?;
 c.execute("INSERT INTO market_compliance_reviews(state,model,category,status,owner,reference,notes,next_review,expires_on) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",params![f.state,f.model,f.category,f.status,f.owner.trim(),f.reference.trim(),f.notes.trim(),f.next_review,expiry]).map_err(err)?;
 Ok(Redirect::to("/#compliance"))
}
const SUMMARY:&str="SELECT state,model,CAST(COUNT(*) AS TEXT),CAST(SUM(attention NOT IN ('Current evidence','Due soon')) AS TEXT),CAST(SUM(attention='Due soon') AS TEXT),COALESCE(group_concat(CASE WHEN attention NOT IN ('Current evidence','Due soon') THEN category END,', '),'') FROM market_compliance_current GROUP BY state,model ORDER BY state,model";
const PLACEMENTS:&str="SELECT CAST(p.id AS TEXT),ca.name,j.title,j.state,j.model,COALESCE(o.review_status,'Unreviewed'),CAST((SELECT COUNT(*) FROM market_compliance_current m WHERE m.state=j.state AND m.model=j.model AND m.attention NOT IN ('Current evidence','Due soon')) AS TEXT),CAST((SELECT COUNT(*) FROM market_compliance_current m WHERE m.state=j.state AND m.model=j.model AND m.attention='Due soon') AS TEXT) FROM placements p JOIN submissions s ON s.id=p.submission_id JOIN candidates ca ON ca.id=s.candidate_id JOIN jobs j ON j.id=s.job_id LEFT JOIN onboarding o ON o.placement_id=p.id ORDER BY p.id DESC LIMIT 200";
fn options(h:&mut String,values:&[&str]){for v in values{h.push_str(&format!("<option>{}</option>",crate::escape(v)));}}
pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
 h.push_str(r#"<h2>Market obligations and renewals</h2><p>Track each operating state and engagement model independently. Categories are review prompts, not universal requirements. Record the actual applicability, responsible owner, supporting agency or adviser reference, and reassessment date. Existing general review records are retained but are not automatically treated as model-specific evidence. Verify each placement’s actual work locations, residence, locality, occupation, broker agreement and classification separately.</p><p>Official starting points: <a href="https://dor.georgia.gov/taxes/register-new-business-georgia" target="_blank" rel="noopener noreferrer">Georgia registration</a> · <a href="https://www.tn.gov/workforce/employers/tax-and-insurance.html" target="_blank" rel="noopener noreferrer">Tennessee employer tax and insurance</a> · <a href="https://www.sos.alabama.gov/business-entities/llcs" target="_blank" rel="noopener noreferrer">Alabama LLC registration</a> · <a href="https://www.revenue.alabama.gov/tax-types/income-tax-withholding/" target="_blank" rel="noopener noreferrer">Alabama withholding</a> · <a href="https://www.floridarevenue.com/taxes/businesses/Pages/outstate.aspx" target="_blank" rel="noopener noreferrer">Florida out-of-state business</a>. These links are starting points, not determinations of which registrations apply.</p>
 <details open><summary>Record or reassess an obligation</summary><form method="post" action="/market-compliance-review"><label>State <select name="state">"#);
 options(h,STATES);h.push_str("</select></label><label>Engagement model <select name='model'>");options(h,MODELS);
 h.push_str("</select></label><label>Category <select name='category'>");options(h,CATEGORIES);
 h.push_str("</select></label><label>Review status <select name='status'>");options(h,STATUSES);
 h.push_str(r#"</select></label><label>Responsible reviewer or owner <input name="owner" maxlength="100" required></label><label>Agency/adviser or evidence reference <input name="reference" maxlength="300" placeholder="Reference only; no tax IDs"></label><label>Scope and rationale <input name="notes" maxlength="1000" required placeholder="Applicability, limitations and next steps"></label><label>Next reassessment date <input name="next_review" type="date" required></label><label>Evidence expiration (if applicable) <input name="expires_on" type="date"></label><button>Record market review</button></form></details>"#);
 h.push_str("<h3>Market review coverage</h3><p>Gaps include unreviewed, pending, overdue or expired categories. Due soon means a reassessment or evidence expiry within 30 days. Zero gaps is not permission to operate or deploy a worker.</p><div class='tablewrap'><table><thead><tr><th>State</th><th>Model</th><th>Review categories</th><th>Gaps</th><th>Due soon</th><th>Gap categories</th></tr></thead><tbody>");
 h.push_str(&rows(c,SUMMARY).map_err(err)?.join(""));
 h.push_str("</tbody></table></div><h3>Current obligation records</h3><input class='filter' type='search' aria-label='Filter market obligations' placeholder='Search state, model or obligation'><div class='tablewrap'><table><thead><tr><th>State</th><th>Model</th><th>Category</th><th>Review status</th><th>Attention</th><th>Owner</th><th>Next review UTC date</th><th>Expiration UTC date</th><th>Reference</th><th>Scope and rationale</th></tr></thead><tbody>");
 h.push_str(&rows(c,"SELECT state,model,category,status,attention,COALESCE(owner,''),COALESCE(next_review,''),COALESCE(expires_on,''),COALESCE(reference,''),COALESCE(notes,'') FROM market_compliance_current ORDER BY CASE attention WHEN 'Expired' THEN 0 WHEN 'Review due' THEN 1 WHEN 'Needs review' THEN 2 WHEN 'Pending' THEN 3 WHEN 'Due soon' THEN 4 WHEN 'Unreviewed' THEN 5 ELSE 6 END,state,model,category").map_err(err)?.join(""));
 h.push_str("</tbody></table></div><h3>Placement review indicators</h3><p>Up to 200 recent placements. Market gaps use the requisition’s recorded state and model only, not worker residence or local jurisdiction. Independent placement review is always necessary. No placement or payroll operation is automatically cleared or blocked by these indicators.</p><div class='tablewrap'><table><thead><tr><th>Placement</th><th>Worker</th><th>Job</th><th>Recorded state</th><th>Model</th><th>Onboarding evidence</th><th>Market gaps</th><th>Due soon</th></tr></thead><tbody>");
 h.push_str(&rows(c,PLACEMENTS).map_err(err)?.join(""));
 h.push_str("</tbody></table></div><h3>Market review history (latest 100)</h3><div class='tablewrap'><table><thead><tr><th>Review ID</th><th>State</th><th>Model</th><th>Category</th><th>Status</th><th>Owner</th><th>Evidence</th><th>Notes</th><th>Next review</th><th>Expires</th><th>Recorded UTC</th></tr></thead><tbody>");
 h.push_str(&rows(c,"SELECT CAST(id AS TEXT),state,model,category,status,owner,reference,notes,next_review,COALESCE(expires_on,''),created_at FROM market_compliance_reviews ORDER BY id DESC LIMIT 100").map_err(err)?.join(""));
 h.push_str("</tbody></table></div>");Ok(())
}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn market_matrix_and_history(){
  let c=Connection::open_in_memory().unwrap();crate::init(&c).unwrap();init(&c).unwrap();init(&c).unwrap();
  let count:i64=c.query_row("SELECT COUNT(*) FROM market_compliance_current",[],|r|r.get(0)).unwrap();assert_eq!(count,144);
  c.execute_batch("INSERT INTO market_compliance_reviews(state,model,category,status,owner,reference,notes,next_review,expires_on) VALUES('GA','W-2','Business registration','Evidence recorded','Owner','ref','scope',date('now','+90 days'),NULL);").unwrap();
  let attention=|model:&str|c.query_row("SELECT attention FROM market_compliance_current WHERE state='GA' AND model=?1 AND category='Business registration'",[model],|r|r.get::<_,String>(0)).unwrap();
  assert_eq!(attention("W-2"),"Current evidence");assert_eq!(attention("1099"),"Unreviewed");
  c.execute_batch("INSERT INTO market_compliance_reviews(state,model,category,status,owner,reference,notes,next_review,expires_on) VALUES('GA','W-2','Business registration','Evidence recorded','Owner','ref2','scope',date('now','+90 days'),date('now','-1 day'));").unwrap();
  assert_eq!(attention("W-2"),"Expired");assert!(c.execute("DELETE FROM market_compliance_reviews",[]).is_err());
 }
}
