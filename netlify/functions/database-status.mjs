import {identity as accountIdentity} from '../lib/accounts.mjs';
import { timingSafeEqual, createHash, createHmac, randomBytes } from 'node:crypto';
import { getDatabase } from '@netlify/database';
const digest=s=>createHash('sha256').update(s).digest();
const TTL=86400;
const cookieName='__Host-wfd_ai';
function loadRoster(raw){try{const o=JSON.parse(raw||'{}');if(!o||Array.isArray(o)||typeof o!=='object')return {};return Object.fromEntries(Object.entries(o).filter(([u,n])=>/^\d{3}$/.test(u)&&typeof n==='string'&&n.trim()&&n.length<=120).map(([u,n])=>[u,n.trim()]));}catch{return {};}}
const sign=(payload,pass)=>createHmac('sha256',pass).update('wfd-ai-session-v2:'+payload).digest('base64url');
function issueSession(pass,unit,now=Math.floor(Date.now()/1000)){const exp=now+TTL,payload=exp+'.'+unit+'.'+randomBytes(24).toString('base64url');return {token:payload+'.'+sign(payload,pass),exp};}
function readIdentity(token,pass,roster,now=Math.floor(Date.now()/1000)){if(typeof token!=='string'||token.length>200||!/^\d{10,12}\.\d{3}\.[A-Za-z0-9_-]{32}\.[A-Za-z0-9_-]{43}$/.test(token))return null;const [exp,unit,nonce,signature]=token.split('.');const expected=sign(exp+'.'+unit+'.'+nonce,pass);if(!timingSafeEqual(digest(signature),digest(expected)))return null;const n=Number(exp);return n>now&&n<=now+TTL&&Object.hasOwn(roster,unit)?{exp:n,unit,name:roster[unit]}:null;}
function readSession(req){return (req.headers.get('cookie')||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(cookieName+'='))?.slice(cookieName.length+1)||'';}

const response=(status,body)=>new Response(JSON.stringify(body),{status,headers:{'Content-Type':'application/json','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}});
export default async function handler(req){
 if(req.method!=='POST')return response(405,{error:'POST required'});
 if((req.headers.get('origin')&&req.headers.get('origin')!==new URL(req.url).origin)||req.headers.get('sec-fetch-site')==='cross-site')return response(403,{error:'Cross-origin request denied'});
 const key=process.env.OPENAI_API_KEY,pass=process.env.WFD_SCAN_ACCESS_CODE;
 if(!key||!pass)return response(503,{error:'Personnel access not configured'});
 const signingKey=createHmac('sha256',key).update('wfd-session-signing-v3:'+pass).digest('hex');
 const roster=loadRoster(process.env.WFD_PERSONNEL_ROSTER);
 let individual=null;try{individual=await accountIdentity(req);}catch{return response(503,{error:'Account service unavailable'});}if(!individual&&!readIdentity(readSession(req),signingKey,roster))return response(401,{error:'Sign in to check database access'});
 try{
 const db=getDatabase();
 const rows=await db.sql`SELECT (SELECT count(*) FROM public.wfd_equipment)::text AS equipment_count, (SELECT count(*) FROM public.wfd_equipment_audit)::text AS audit_count`;
 return response(200,{connected:true,schemaVersion:1,equipmentCount:rows[0].equipment_count,auditCount:rows[0].audit_count});
 }catch(e){return response(503,{error:'Database connection or schema unavailable. Check Netlify deployment logs.'});}
}
export const config={path:'/.netlify/functions/database-status',rateLimit:{windowLimit:10,windowSize:60,aggregateBy:['ip','domain']}};
