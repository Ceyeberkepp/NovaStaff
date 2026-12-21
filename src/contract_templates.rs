use axum::{extract::{State,Form},Extension,response::Redirect};
use rusqlite::{Connection,params};
use serde::Deserialize;
use crate::{Db,Err,bad,err,escape,valid,admin_settings::{self,AdminActor}};
fn kind(k:&str)->bool{matches!(k,"Master service agreement"|"Staffing agreement"|"Statement of work"|"Other")}
const VARIABLES:[&str;6]=["company_name","company_kind","contract_title","effective_date","end_date","billing_rate"];
fn substitute(body:&str,values:&[(&str,&str)])->Result<String,Err>{
 let mut out=String::new();let mut rest=body;
 while let Some(start)=rest.find("{{"){
  let prefix=&rest[..start];if prefix.contains("}}"){return Err(bad())}out.push_str(prefix);
  rest=&rest[start+2..];
  let end=rest.find("}}").ok_or_else(bad)?;
  let name=rest[..end].trim();
  if !VARIABLES.contains(&name){return Err((axum::http::StatusCode::BAD_REQUEST,"Unknown contract template variable".into()))}
  let value=values.iter().find(|(k,_)|*k==name).map(|(_,v)|*v).filter(|v|!v.trim().is_empty()).ok_or_else(||(axum::http::StatusCode::BAD_REQUEST,"Required contract template value missing".into()))?;
  out.push_str(value);if out.len()>100000{return Err(bad())}
  rest=&rest[end+2..];
 }
 if rest.contains("}}"){return Err(bad())}out.push_str(rest);if out.len()>100000{return Err(bad())}Ok(out)
}
fn rate(s:&str)->bool{
 if s.is_empty(){return true}
 let (whole,frac)=s.split_once('.').unwrap_or((s,""));
 !whole.is_empty()&&whole.len()<=6&&whole.bytes().all(|b|b.is_ascii_digit())&&(if s.contains('.') { !frac.is_empty()&&frac.len()<=2&&frac.bytes().all(|b|b.is_ascii_digit()) }else{true})
}
pub fn init(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch("CREATE TABLE IF NOT EXISTS contract_templates(id INTEGER PRIMARY KEY,name TEXT NOT NULL,kind TEXT NOT NULL CHECK(kind IN ('Master service agreement','Staffing agreement','Statement of work','Other')),body TEXT NOT NULL CHECK(length(body) BETWEEN 1 AND 20000),version INTEGER NOT NULL CHECK(version>0),created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,UNIQUE(name,version)); CREATE TABLE IF NOT EXISTS contract_template_drafts(contract_id INTEGER PRIMARY KEY REFERENCES contracts(id),template_id INTEGER NOT NULL REFERENCES contract_templates(id),body TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);")
}
pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
 h.push_str(r#"<section id="contract-templates" class="workspace"><div class="eyebrow">CONTRACT MANAGEMENT</div><h2>Contract templates</h2><p>Store organization-approved text as versioned templates and create draft records. Templates are not legal advice or executed agreements. Review every draft before use.</p><p>Available variables: <code>{{company_name}}</code>, <code>{{company_kind}}</code>, <code>{{contract_title}}</code>, <code>{{effective_date}}</code>, <code>{{end_date}}</code>, <code>{{billing_rate}}</code> (USD per hour, explicitly supplied). Missing or unknown variables prevent generation.</p><form method="post" action="/contract-templates"><label>Template name <input name="name" maxlength="200" required></label><label>Type <select name="kind"><option>Master service agreement</option><option>Staffing agreement</option><option>Statement of work</option><option>Other</option></select></label><label>Approved source text <textarea name="body" maxlength="20000" required></textarea></label><button>Save new version</button></form><div class="tablewrap"><table><tr><th>ID</th><th>Name</th><th>Type</th><th>Version</th><th>Created UTC</th></tr>"#);
 h.push_str(&crate::rows(c,"SELECT CAST(id AS TEXT),name,kind,CAST(version AS TEXT),created_at FROM contract_templates ORDER BY name,version DESC").map_err(err)?.join(""));
 h.push_str(r#"</table></div><h3>Create contract draft</h3><form method="post" action="/contract-template-draft"><label>Template ID <input name="template_id" type="number" min="1" required></label><label>Company ID <input name="company_id" type="number" min="1" required></label><label>Contract title <input name="title" maxlength="200" required></label><label>Effective date <input name="effective_date" type="date"></label><label>End date <input name="end_date" type="date"></label><label>Billing rate USD/hour <input name="billing_rate" inputmode="decimal" maxlength="9"></label><button>Create draft</button></form><h3>Generated drafts</h3>"#);
 let mut q=c.prepare("SELECT d.contract_id,t.name,t.version,d.body,k.title,k.status FROM contract_template_drafts d JOIN contract_templates t ON t.id=d.template_id JOIN contracts k ON k.id=d.contract_id ORDER BY d.contract_id DESC LIMIT 50").map_err(err)?;
 let rows=q.query_map([],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,i64>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?,r.get::<_,String>(5)?))).map_err(err)?;
 for row in rows{let(id,name,v,body,title,status)=row.map_err(err)?;h.push_str(&format!("<details><summary>#{id} — {} · {} · {} v{v}</summary><pre style='white-space:pre-wrap;overflow-wrap:anywhere'>{}</pre></details>",escape(&title),escape(&status),escape(&name),escape(&body)));}
 h.push_str("</section>");Ok(())
}
#[derive(Deserialize)]pub struct Template{name:String,kind:String,body:String}
pub async fn save(State(db):State<Db>,Extension(actor):Extension<AdminActor>,Form(f):Form<Template>)->Result<Redirect,Err>{
 if !valid(&f.name,200)||!kind(&f.kind)||!valid(&f.body,20000){return Err(bad())}
 let sample:Vec<(&str,&str)>=VARIABLES.iter().map(|v|(*v,"sample")).collect();substitute(&f.body,&sample)?;
 let mut c=db.lock().map_err(|_|bad())?;let tx=c.transaction().map_err(err)?;
 tx.execute("INSERT INTO contract_templates(name,kind,body,version) SELECT ?1,?2,?3,COALESCE(MAX(version),0)+1 FROM contract_templates WHERE name=?1",params![f.name.trim(),f.kind,f.body]).map_err(err)?;
 let id=tx.last_insert_rowid();admin_settings::record(&tx,&actor,"Saved contract template version",&id.to_string()).map_err(err)?;tx.commit().map_err(err)?;Ok(Redirect::to("/#contract-templates"))
}
#[derive(Deserialize)]pub struct Draft{template_id:i64,company_id:i64,title:String,#[serde(default)]effective_date:String,#[serde(default)]end_date:String,#[serde(default)]billing_rate:String}
pub async fn draft(State(db):State<Db>,Extension(actor):Extension<AdminActor>,Form(f):Form<Draft>)->Result<Redirect,Err>{
 if f.template_id<=0||f.company_id<=0||!valid(&f.title,200)||(!f.effective_date.is_empty()&&!crate::valid_date(&f.effective_date))||(!f.end_date.is_empty()&&!crate::valid_date(&f.end_date))||(!f.effective_date.is_empty()&&!f.end_date.is_empty()&&f.end_date<f.effective_date)||!rate(&f.billing_rate){return Err(bad())}
 let mut c=db.lock().map_err(|_|bad())?;let tx=c.transaction().map_err(err)?;
 let (kind,body):(String,String)=tx.query_row("SELECT kind,body FROM contract_templates WHERE id=?1",params![f.template_id],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|_|bad())?;
 let(company_name,company_kind):(String,String)=tx.query_row("SELECT name,kind FROM companies WHERE id=?1",params![f.company_id],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|_|bad())?;
 let body=substitute(&body,&[("company_name",&company_name),("company_kind",&company_kind),("contract_title",f.title.trim()),("effective_date",&f.effective_date),("end_date",&f.end_date),("billing_rate",&f.billing_rate)])?;
 tx.execute("INSERT INTO contracts(company_id,title,kind,reference,status,notes) VALUES(?1,?2,?3,'','Draft','Generated from versioned template; review required')",params![f.company_id,f.title.trim(),kind]).map_err(|_|bad())?;
 let id=tx.last_insert_rowid();
 tx.execute("INSERT INTO contract_template_drafts(contract_id,template_id,body) VALUES(?1,?2,?3)",params![id,f.template_id,body]).map_err(err)?;
 if !f.end_date.is_empty(){tx.execute("INSERT INTO contract_terms(contract_id,effective_date,end_date) VALUES(?1,?2,?3)",params![id,f.effective_date,f.end_date]).map_err(err)?;}
 admin_settings::record(&tx,&actor,"Generated contract draft",&id.to_string()).map_err(err)?;tx.commit().map_err(err)?;Ok(Redirect::to("/#contract-templates"))
}
#[cfg(test)]mod tests{use super::*;#[test]fn template_types(){assert!(kind("Statement of work"));assert!(!kind("Executed externally"));}}

#[cfg(test)]mod variable_tests{use super::*;#[test]fn substitution(){assert_eq!(substitute("Agreement: {{ company_name }}", &[("company_name","Acme {{end_date}}")]).unwrap(),"Agreement: Acme {{end_date}}");assert!(substitute("{{unknown}}",&[]).is_err());assert!(substitute("{{end_date}}",&[("end_date","")]).is_err());assert!(substitute("{{company_name",&[]).is_err());assert!(rate("125.50"));assert!(!rate("-1"));assert!(!rate("1.999"));}}
