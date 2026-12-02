
import {getDatabase} from '@netlify/database';
import {randomBytes,createHash,timingSafeEqual} from 'node:crypto';
import {roster,response,sameOrigin,hashPassword,identity} from '../lib/accounts.mjs';
const digest=s=>createHash('sha256').update(s).digest();
const roles=['firefighter','officer','maintenance'];
export default async function handler(req){
 if(!sameOrigin(req))return response(403,{error:'Request denied'});
 try{
 const raw=await req.text();if(raw.length>4096)return response(413,{error:'Request too large'});
 const {unit,action,role}=JSON.parse(raw),names=roster(),db=getDatabase();
 if(action==='bootstrap'||action==='recover'){
 const secret=process.env.WFD_ACCOUNT_ADMIN_SECRET,supplied=req.headers.get('x-wfd-admin-secret')||'';
 if(!secret||secret.length<32)return response(503,{error:'Administrator secret not configured'});
 if(!supplied||supplied.length>256||!timingSafeEqual(digest(secret),digest(supplied)))return response(401,{error:'Unauthorized'});
 if(unit!=='521'||!Object.hasOwn(names,unit))return response(400,{error:'Initial administrator must be roster unit 521'});
 const temp=randomBytes(18).toString('base64url'),hash=await hashPassword(temp);
 if(action==='recover'){
 const recovered=await db.sql`WITH changed AS (UPDATE public.wfd_accounts SET password_hash=${hash},temporary=true,enabled=true,failed_attempts=0,locked_until=NULL,revision=revision+1,updated_at=now() WHERE unit=${unit} AND role='admin' RETURNING unit), logged AS (INSERT INTO public.wfd_account_admin_audit(actor,target_unit,action,detail) SELECT 'recovery',unit,'issue','Administrator recovery; sessions revoked' FROM changed) SELECT unit FROM changed`;
 if(!recovered[0])return response(404,{error:'Administrator not established. Use initial setup.'});
 return response(200,{unit,temporaryPassword:temp});
 }
 const rows=await db.sql`WITH changed AS (INSERT INTO public.wfd_accounts(unit,password_hash,role) SELECT ${unit},${hash},'admin' WHERE NOT EXISTS (SELECT 1 FROM public.wfd_accounts WHERE role='admin') ON CONFLICT DO NOTHING RETURNING unit), logged AS (INSERT INTO public.wfd_account_admin_audit(actor,target_unit,action,detail) SELECT 'bootstrap',unit,'bootstrap','Initial administrator' FROM changed) SELECT unit FROM changed`;
 if(!rows[0])return response(409,{error:'Administrator already established or unit already has an account. Use authorized recovery.'});
 return response(200,{unit,temporaryPassword:temp});
 }
 const actor=await identity(req);
 if(!actor||actor.role!=='admin')return response(403,{error:'Individual administrator sign-in required'});
 if(action==='list'){
 const rows=await db.sql`SELECT unit,role,enabled,temporary,locked_until FROM public.wfd_accounts ORDER BY unit`;
 const audit=await db.sql`SELECT actor,target_unit,action,detail,occurred_at FROM public.wfd_account_admin_audit ORDER BY id DESC LIMIT 30`;
 return response(200,{members:Object.entries(names).map(([u,name])=>({unit:u,name,account:rows.find(r=>r.unit===u)||null})),audit});
 }
 if(typeof unit!=='string'||!/^\d{3}$/.test(unit)||unit===actor.unit||!Object.hasOwn(names,unit))return response(400,{error:'Select another roster member'});
 if(action==='issue'){
 const temp=randomBytes(18).toString('base64url'),hash=await hashPassword(temp);
 const rows=await db.sql`WITH changed AS (INSERT INTO public.wfd_accounts(unit,password_hash) VALUES (${unit},${hash}) ON CONFLICT(unit) DO UPDATE SET password_hash=EXCLUDED.password_hash,temporary=true,enabled=true,failed_attempts=0,locked_until=NULL,revision=wfd_accounts.revision+1,updated_at=now() WHERE wfd_accounts.role<>'admin' RETURNING unit), logged AS (INSERT INTO public.wfd_account_admin_audit(actor,target_unit,action,detail) SELECT ${actor.unit},unit,'issue','Temporary password issued; old sessions revoked' FROM changed) SELECT unit FROM changed`;
 if(!rows[0])return response(409,{error:'Account cannot be changed'});
 return response(200,{unit,temporaryPassword:temp});
 }
 if(action==='disable'){
 const rows=await db.sql`WITH changed AS (UPDATE public.wfd_accounts SET enabled=false,revision=revision+1,updated_at=now() WHERE unit=${unit} AND role<>'admin' RETURNING unit), logged AS (INSERT INTO public.wfd_account_admin_audit(actor,target_unit,action) SELECT ${actor.unit},unit,'disable' FROM changed) SELECT unit FROM changed`;
 return rows[0]?response(200,{unit,disabled:true}):response(404,{error:'Account unavailable'});
 }
 if(action==='role'&&roles.includes(role)){
 const rows=await db.sql`WITH changed AS (UPDATE public.wfd_accounts SET role=${role},revision=revision+1,updated_at=now() WHERE unit=${unit} AND role<>'admin' RETURNING unit), logged AS (INSERT INTO public.wfd_account_admin_audit(actor,target_unit,action,detail) SELECT ${actor.unit},unit,'role',${role} FROM changed) SELECT unit FROM changed`;
 return rows[0]?response(200,{unit,role}):response(404,{error:'Account unavailable'});
 }
 return response(400,{error:'Unsupported action'});
 }catch{return response(503,{error:'Account administration unavailable. Check deployment and database migration.'});}
}
export const config={path:'/.netlify/functions/account-admin',rateLimit:{windowLimit:10,windowSize:180,aggregateBy:['ip','domain']}};
