import {getDatabase} from '@netlify/database';
import {identity,roster,response,sameOrigin} from '../lib/accounts.mjs';
const types=['Firefighter','Station','Apparatus','Trailer','Team / Division','Storage','Unassigned'];
const statuses=['Unconfirmed','In service','Spare','Out of service','Retired'];
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function record(r){return {id:r.id,revision:String(r.revision),asset:r.asset_number||'',type:r.equipment_type,manufacturer:r.manufacturer,serial:r.serial_number||'',model:r.model||'',mfg:r.manufacture_date_label||'',measured:r.firefighter_name_label||'',assignmentType:r.assignment_type,assigned:r.assigned_to||'',assignedUnit:r.assigned_unit||'',assignmentLocation:r.assignment_location||'',station:r.station||'',shift:r.shift_label||'',size:r.size_label||'',length:r.length_label||'',nfpa:r.nfpa_label||'',style:r.style_number||'',parent:r.associated_asset_label||'',gearStatus:r.gear_status,notes:r.notes||'',scannedBy:r.last_inspected_by_name||r.created_by_name_snapshot,scannerUnit:r.last_inspected_by_unit||r.created_by_unit,verifiedAt:r.verified_at||r.created_at,central:true};}
export default async function handler(req){
 if(!sameOrigin(req))return response(403,{error:'Request denied'});
 try{
 const actor=await identity(req);if(!actor)return response(401,{error:'Individual account required for shared inventory'});
 const raw=await req.text();if(raw.length>24000)return response(413,{error:'Request too large'});
 const body=JSON.parse(raw),db=getDatabase();
 if(body.action==='list'){
 const rows=await db.sql`SELECT * FROM public.wfd_equipment WHERE archived_at IS NULL ORDER BY updated_at DESC LIMIT 2001`;
 if(rows.length>2000)return response(409,{error:'Inventory exceeds pilot listing limit; contact administrator'});
 return response(200,{records:rows.map(record)});
 }
 if(body.action!=='create')return response(403,{error:'Central editing and archiving are not enabled in this release'});
 if(!['admin','firefighter','officer','maintenance'].includes(actor.role))return response(403,{error:'Permission denied'});
 const r=body.record;if(!r||typeof r!=='object'||!uuid.test(r.id||''))return response(400,{error:'Invalid record ID'});
 const fields=['asset','type','manufacturer','serial','model','mfg','measured','assignmentType','assigned','assignedUnit','assignmentLocation','station','shift','size','length','nfpa','style','parent','gearStatus','notes'];
 const v={};for(const k of fields){const x=r[k]??'';if(typeof x!=='string'||x.length>(k==='notes'?2000:240))return response(400,{error:'Invalid field: '+k});v[k]=x.trim();}
 if(!v.type||v.type.length>120||!v.manufacturer||v.manufacturer.length>120||!types.includes(v.assignmentType)||!statuses.includes(v.gearStatus)||(!v.asset&&!v.serial))return response(400,{error:'Type, manufacturer, assignment, status and asset or serial number are required'});
 if(v.assignmentType==='Firefighter'){const names=roster();if(!Object.hasOwn(names,v.assignedUnit))return response(400,{error:'Select a roster firefighter'});v.assigned=names[v.assignedUnit];}else{v.assignedUnit='';if(v.assignmentType==='Unassigned')v.assigned='';else if(!v.assigned)return response(400,{error:'Assignment destination required'});}
 const rows=await db.sql`WITH added AS (INSERT INTO public.wfd_equipment(id,asset_number,equipment_type,manufacturer,serial_number,model,manufacture_date_label,firefighter_name_label,assignment_type,assigned_to,assigned_unit,assigned_name_snapshot,assignment_location,station,apparatus,shift_label,size_label,length_label,nfpa_label,style_number,associated_asset_label,gear_status,notes,created_by_unit,created_by_name_snapshot,last_inspected_by_unit,last_inspected_by_name,verified_at) VALUES (${r.id}::uuid,${v.asset},${v.type},${v.manufacturer},${v.serial},${v.model},${v.mfg},${v.measured},${v.assignmentType},${v.assigned},nullif(${v.assignedUnit},''),CASE WHEN ${v.assignmentType}='Firefighter' THEN ${v.assigned} ELSE NULL END,${v.assignmentLocation},${v.station},CASE WHEN ${v.assignmentType}='Apparatus' THEN ${v.assigned} ELSE NULL END,${v.shift},${v.size},${v.length},${v.nfpa},${v.style},${v.parent},${v.gearStatus},${v.notes},${actor.unit},${actor.name},${actor.unit},${actor.name},now()) ON CONFLICT DO NOTHING RETURNING *), logged AS (INSERT INTO public.wfd_equipment_audit(equipment_id,action,actor_unit,actor_name_snapshot,after_record) SELECT id,'create',${actor.unit},${actor.name},to_jsonb(added) FROM added) SELECT * FROM added`;
 if(!rows[0])return response(409,{error:'Duplicate asset, serial or record ID. Refresh central inventory before retrying.'});
 return response(201,{record:record(rows[0])});
 }catch{return response(503,{error:'Central inventory unavailable. Record not confirmed; refresh inventory before retrying.'});}
}
export const config={path:'/.netlify/functions/inventory',rateLimit:{windowLimit:60,windowSize:60,aggregateBy:['ip','domain']}};
