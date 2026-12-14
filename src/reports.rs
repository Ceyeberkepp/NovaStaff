use rusqlite::Connection;
use crate::{Err,err};
pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
 h.push_str(r#"<section id="reports" class="workspace"><div class="eyebrow">BUSINESS INTELLIGENCE</div><h2>Operations reporting</h2><p>All-time recorded activity by state. Placement counts are pending compliance review, not active workers. Invoiced amounts are not recognized revenue.</p><div class="tablewrap"><table><thead><tr><th>State</th><th>Jobs</th><th>Applications</th><th>Interviews (stage)</th><th>Selected</th><th>Placements</th><th>Approved hours</th><th>Issued USD</th><th>Received USD</th><th>Outstanding USD</th></tr></thead><tbody>"#);
 let mut q=c.prepare(r#"
 WITH states(state) AS (VALUES ('GA'),('TN'),('AL'),('FL')),
 j AS (SELECT state,COUNT(*) n FROM jobs GROUP BY state),
 s AS (SELECT j.state,COUNT(*) n,SUM(s.stage='Interview') interviews,SUM(s.stage='Selected') selected FROM submissions s JOIN jobs j ON j.id=s.job_id GROUP BY j.state),
 p AS (SELECT j.state,COUNT(*) n FROM placements p JOIN submissions s ON s.id=p.submission_id JOIN jobs j ON j.id=s.job_id GROUP BY j.state),
 t AS (SELECT j.state,SUM(t.minutes) minutes FROM timesheets t JOIN placements p ON p.id=t.placement_id JOIN submissions s ON s.id=p.submission_id JOIN jobs j ON j.id=s.job_id WHERE t.status='Approved' GROUP BY j.state),
 i AS (SELECT j.state,SUM(i.amount_cents) issued,SUM(COALESCE((SELECT SUM(v.amount_cents) FROM invoice_payments v WHERE v.invoice_id=i.id),0)) paid FROM issued_invoices i JOIN invoice_drafts d ON d.id=i.draft_id JOIN timesheets t ON t.id=d.timesheet_id JOIN placements p ON p.id=t.placement_id JOIN submissions s ON s.id=p.submission_id JOIN jobs j ON j.id=s.job_id GROUP BY j.state)
 SELECT states.state,COALESCE(j.n,0),COALESCE(s.n,0),COALESCE(s.interviews,0),COALESCE(s.selected,0),COALESCE(p.n,0),COALESCE(t.minutes,0),COALESCE(i.issued,0),COALESCE(i.paid,0) FROM states LEFT JOIN j USING(state) LEFT JOIN s USING(state) LEFT JOIN p USING(state) LEFT JOIN t USING(state) LEFT JOIN i USING(state)
 "#).map_err(err)?;
 let list=q.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?,r.get::<_,i64>(3)?,r.get::<_,i64>(4)?,r.get::<_,i64>(5)?,r.get::<_,i64>(6)?,r.get::<_,i64>(7)?,r.get::<_,i64>(8)?))).map_err(err)?;
 for row in list{let(state,jobs,apps,interviews,selected,placements,minutes,issued,paid)=row.map_err(err)?;
 h.push_str(&format!("<tr><td>{}</td><td>{jobs}</td><td>{apps}</td><td>{interviews}</td><td>{selected}</td><td>{placements}</td><td>{:.2}</td><td>{}</td><td>{}</td><td>{}</td></tr>",crate::escape(&state),minutes as f64/60.0,crate::money(issued),crate::money(paid),crate::money(issued-paid)));}
 h.push_str("</tbody></table></div><h2>Engagement model activity</h2><div class='tablewrap'><table><thead><tr><th>Model</th><th>Jobs</th><th>Applications</th><th>Placements</th></tr></thead><tbody>");
 h.push_str(&crate::rows(c,"WITH models(model) AS (VALUES ('W-2'),('1099'),('C2C'),('Direct hire')) SELECT m.model,CAST((SELECT COUNT(*) FROM jobs j WHERE j.model=m.model) AS TEXT),CAST((SELECT COUNT(*) FROM submissions s JOIN jobs j ON j.id=s.job_id WHERE j.model=m.model) AS TEXT),CAST((SELECT COUNT(*) FROM placements p JOIN submissions s ON s.id=p.submission_id JOIN jobs j ON j.id=s.job_id WHERE j.model=m.model) AS TEXT) FROM models m").map_err(err)?.join(""));
 h.push_str("</tbody></table></div></section>");Ok(())
}
