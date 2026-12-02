import {getDatabase} from '@netlify/database';
import {randomBytes,createHash,scrypt,timingSafeEqual} from 'node:crypto';
import {promisify} from 'node:util';
const derive=promisify(scrypt);
const cookie='__Host-wfd_account';
const digest=s=>createHash('sha256').update(s).digest('hex');
export const roster=()=>{try{const x=JSON.parse(process.env.WFD_PERSONNEL_ROSTER||'{}');return Object.fromEntries(Object.entries(x).filter(([u,n])=>/^\d{3}$/.test(u)&&typeof n==='string'&&n.trim()));}catch{return {};}};
export const tokenFrom=req=>(req.headers.get('cookie')||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(cookie+'='))?.slice(cookie.length+1)||'';
export const accountCookie=(t,age)=>cookie+'='+t+'; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age='+age;
export const response=(status,body,c)=>{const r=new Response(JSON.stringify(body),{status,headers:{'Content-Type':'application/json','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}});if(c)r.headers.append('Set-Cookie',c);return r;};
export const sameOrigin=req=>req.method==='POST'&&(!req.headers.get('origin')||req.headers.get('origin')===new URL(req.url).origin)&&req.headers.get('sec-fetch-site')!=='cross-site';
export async function hashPassword(p){const salt=randomBytes(16).toString('hex');const key=await derive(p,salt,64,{N:32768,r:8,p:1,maxmem:64*1024*1024});return 'scrypt:'+salt+':'+key.toString('hex');}
export async function verifyPassword(p,h){const parts=String(h||'').split(':');const valid=parts.length===3&&parts[0]==='scrypt'&&/^[a-f0-9]{32}$/.test(parts[1])&&/^[a-f0-9]{128}$/.test(parts[2]);const key=await derive(p,valid?parts[1]:'0'.repeat(32),64,{N:32768,r:8,p:1,maxmem:64*1024*1024});return valid&&timingSafeEqual(key,Buffer.from(parts[2],'hex'));}
export async function identity(req){const t=tokenFrom(req);if(!/^[a-f0-9]{64}$/.test(t))return null;const db=getDatabase();const rows=await db.sql`SELECT a.unit,a.role,s.expires_at FROM public.wfd_account_sessions s JOIN public.wfd_accounts a ON a.unit=s.unit WHERE s.token_hash=${digest(t)} AND s.expires_at>now() AND a.enabled AND NOT a.temporary AND a.revision=s.account_revision`;const row=rows[0],names=roster();return row&&Object.hasOwn(names,row.unit)?{unit:row.unit,name:names[row.unit],role:row.role,exp:Math.floor(new Date(row.expires_at).getTime()/1000)}:null;}
export async function revoke(req){const t=tokenFrom(req);if(/^[a-f0-9]{64}$/.test(t)){const db=getDatabase();await db.sql`DELETE FROM public.wfd_account_sessions WHERE token_hash=${digest(t)}`;}}
export async function issue(db,unit,revision){const t=randomBytes(32).toString('hex');const rows=await db.sql`INSERT INTO public.wfd_account_sessions(token_hash,unit,account_revision,expires_at) SELECT ${digest(t)},unit,revision,now()+interval '24 hours' FROM public.wfd_accounts WHERE unit=${unit} AND revision=${revision} AND enabled AND NOT temporary RETURNING expires_at`;return rows[0]?{token:t,exp:new Date(rows[0].expires_at).getTime()}:null;}
