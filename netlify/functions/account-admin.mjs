import {getDatabase} from '@netlify/database';
import {randomBytes,createHash,timingSafeEqual} from 'node:crypto';
import {roster,response,sameOrigin,hashPassword} from '../lib/accounts.mjs';
const digest=s=>createHash('sha256').update(s).digest();
export default async function handler(req){
 if(!sameOrigin(req))return response(403,{error:'Request denied'});
 const secret=process.env.WFD_ACCOUNT_ADMIN_SECRET,supplied=req.headers.get('x-wfd-admin-secret')||'';
 if(!secret||secret.length<32)return response(503,{error:'Account administration not configured'});
 if(!supplied||supplied.length>256||!timingSafeEqual(digest(secret),digest(supplied)))return response(401,{error:'Unauthorized'});
 try{
 const raw=await req.text();if(raw.length>4096)return response(413,{error:'Request too large'});
 const {unit,action}=JSON.parse(raw),names=roster();
 if(typeof unit!=='string'||!/^\d{3}$/.test(unit))return response(400,{error:'Invalid unit'});
 const db=getDatabase();
 if(action==='disable'){
 await db.sql`UPDATE public.wfd_accounts SET enabled=false,revision=revision+1,updated_at=now() WHERE unit=${unit}`;
 return response(200,{unit,disabled:true});
 }
 if(action!=='issue'||!Object.hasOwn(names,unit))return response(400,{error:'Unknown action or roster member'});
 const temporaryPassword=randomBytes(18).toString('base64url'),hash=await hashPassword(temporaryPassword);
 await db.sql`INSERT INTO public.wfd_accounts(unit,password_hash) VALUES (${unit},${hash}) ON CONFLICT(unit) DO UPDATE SET password_hash=EXCLUDED.password_hash,temporary=true,enabled=true,failed_attempts=0,locked_until=NULL,revision=wfd_accounts.revision+1,updated_at=now()`;
 return response(200,{unit,temporaryPassword});
 }catch{return response(503,{error:'Account administration unavailable'});}
}
export const config={path:'/.netlify/functions/account-admin',rateLimit:{windowLimit:3,windowSize:180,aggregateBy:['ip','domain']}};
