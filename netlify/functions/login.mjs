import {handle} from './scan.mjs';
export default async function login(req){return handle(req,true);}
export const config={path:'/.netlify/functions/login',rateLimit:{windowLimit:3,windowSize:180,aggregateBy:['ip','domain']}};
