import {getDatabase} from '@netlify/database';
import {roster,response,sameOrigin,verifyPassword,hashPassword,issue,accountCookie} from '../lib/accounts.mjs';
export default async function handler(req){
 if(!sameOrigin(req))return response(403,{error:'Request denied'});
 try{
 const raw=await req.text();if(raw.length>4096)return response(413,{error:'Request too large'});
 const {unit,password,newPassword}=JSON.parse(raw);
 if(typeof unit!=='string'||!/^\d{3}$/.test(unit)||typeof password!=='string'||password.length<5||password.length>128)return response(400,{error:'Enter unit and password (5–128 characters)'});
 const names=roster(),db=getDatabase();
 const rows=await db.sql`SELECT unit,password_hash,temporary,enabled,revision,locked_until,role FROM public.wfd_accounts WHERE unit=${unit}`;const a=rows[0];
 const valid=await verifyPassword(password,a?.password_hash);
 if(!a||!a.enabled||!Object.hasOwn(names,unit))return response(401,{error:'Invalid credentials or account unavailable'});
 if(a.locked_until&&new Date(a.locked_until)>new Date())return response(429,{error:'Account temporarily locked. Try again later.',retryAfterSeconds:Math.max(1,Math.ceil((new Date(a.locked_until).getTime()-Date.now())/1000))});
 if(!valid||(a.role==='admin'&&!a.temporary&&password.length<10)){
 await db.sql`UPDATE public.wfd_accounts SET failed_attempts=LEAST(3,CASE WHEN locked_until<=now() THEN 1 ELSE failed_attempts+1 END), locked_until=CASE WHEN (CASE WHEN locked_until<=now() THEN 1 ELSE failed_attempts+1 END)>=3 THEN now()+interval '15 minutes' ELSE NULL END WHERE unit=${unit} AND revision=${a.revision} AND enabled AND (locked_until IS NULL OR locked_until<=now())`;
 return response(401,{error:'Invalid credentials or account unavailable'});
 }
 let revision=a.revision;
 if(a.temporary){
 const minimum=a.role==='admin'?10:5;
 if(newPassword===undefined)return response(200,{changeRequired:true,minimum});
 if(typeof newPassword!=='string'||newPassword.length<minimum||newPassword.length>128||newPassword===password)return response(400,{error:'Choose a different password, '+minimum+'–128 characters'});
 const h=await hashPassword(newPassword);
 const changed=await db.sql`UPDATE public.wfd_accounts SET password_hash=${h},temporary=false,revision=revision+1,failed_attempts=0,locked_until=NULL,updated_at=now() WHERE unit=${unit} AND revision=${a.revision} AND enabled AND temporary AND (locked_until IS NULL OR locked_until<=now()) RETURNING revision`;if(!changed[0])return response(409,{error:'Account changed. Sign in again.'});revision=changed[0].revision;
 }else{
 const changed=await db.sql`UPDATE public.wfd_accounts SET failed_attempts=0,locked_until=NULL WHERE unit=${unit} AND revision=${a.revision} AND enabled AND (locked_until IS NULL OR locked_until<=now()) RETURNING revision`;if(!changed[0])return response(409,{error:'Account changed or locked. Try again later.'});
 }
 const session=await issue(db,unit,revision);if(!session)return response(409,{error:'Account changed. Sign in again.'});
 const result=response(200,{authorized:true,member:{unit,name:names[unit],role:a.role},expiresAt:session.exp,roster:names,mode:'individual'},accountCookie(session.token,86400));result.headers.append('Set-Cookie','__Host-wfd_ai=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0');return result;
 }catch{return response(503,{error:'Account service unavailable. Check database deployment.'});}
}
export const config={path:'/.netlify/functions/account-login',rateLimit:{windowLimit:3,windowSize:180,aggregateBy:['ip','domain']}};
