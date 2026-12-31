import {createHash,randomBytes,timingSafeEqual,scryptSync} from 'node:crypto'
import {getStore} from '@netlify/blobs'
export const database=()=>getStore('jangyu-league-v1')
export const reply=(data,status=200,headers={})=>Response.json(data,{status,headers:{'Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff',...headers}})
export function safePost(req){
  return req.method==='POST' && req.headers.get('origin')===new URL(req.url).origin &&
    req.headers.get('content-type')?.startsWith('application/json') && req.headers.get('X-League-Write')==='1'
}
const digest=s=>createHash('sha256').update(s).digest()
const verifyKey=(pw,salt)=>scryptSync(pw,salt,32,{N:32768,r:8,p:3,maxmem:67108864})
const pin=pw=>/^[0-9]{4}$/.test(pw)

const validPassword=pw=>pin(pw)||pw.trim().length>=10
const authPath='auth/league'
const readAuth=()=>database().getWithMetadata(authPath,{type:'json',consistency:'strong'})
const cookie='__Host-jangyu'
const tokenOf=req=>(req.headers.get('cookie')||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(cookie+'='))?.slice(cookie.length+1)
const key=token=>'session/'+digest(token+':role2').toString('hex')
const cookieHeader=(token,age)=>({'Set-Cookie':cookie+'='+token+'; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age='+age})

export const configured=()=>true
export async function authenticated(req){
 const token=tokenOf(req)
 if(!token||!/^[a-f0-9]{64}$/.test(token))return false
 const [session,record]=await Promise.all([database().get(key(token),{consistency:'strong',type:'json'}),readAuth()])
 return session?.expiry>Date.now()&&record?.data?.roles&&session.generation===record.data.generation&&['admin','viewer'].includes(session.role)?session.role:false
}
const failures='auth/login-failures'
const cooldown=5*60*1000
const attempts=()=>database().getWithMetadata(failures,{type:'json',consistency:'strong'})
const blocked=()=>reply({error:'cooldown'},429,{'Retry-After':'300'})
async function checkPassword(matches){
  let record=await attempts()
  if(record?.data.until>Date.now())return blocked()
  const role=matches()
  if(role==='viewer')return null
  if(role){
    if(record)await database().setJSON(failures,{count:0,until:0},{onlyIfMatch:record.etag})
    return null
  }
  for(let i=0;i<5;i++){
    const now=Date.now(),last=record?.data
    if(last?.until>now)return blocked()
    const count=(last?.lastAt>now-cooldown&&!last.until?last.count:0)+1
    const until=count>=5?now+cooldown:0
    const result=await database().setJSON(failures,{count,until,lastAt:now},record?{onlyIfMatch:record.etag}:{onlyIfNew:true})
    if(result.modified)return until?blocked():reply({},401)
    record=await attempts()
  }
  return blocked()
}
export async function login(req){
  if(!safePost(req))return reply({error:'origin'},403)
  if(!configured())return reply({error:'configuration'},503)
  const body=await req.text()
  if(body.length>16000)return reply({},413)
  let data
  try{data=JSON.parse(body)}catch{return reply({},400)}
  if(data?.logout===true){
    const token=tokenOf(req)
    if(token)await database().delete(key(token))
    return reply({ok:true},200,cookieHeader('',0))
  }

  if(data?.activate){
   if(typeof data.activate!=='string'||digest(data.activate).toString('hex')!=='b77077e9370745f45f599afbff30a186d4458ef8fac253b8ac78ed878a03779d')return reply({},403)
   const previous=await readAuth()
   if(previous?.data?.roles)return reply({},409)
   const [salt,viewer,admin,excluded,corrections,roster]=JSON.parse(data.activate)
   const result=await database().setJSON(authPath,{excluded,corrections,roster,roles:{salt,viewer,admin},generation:randomBytes(16).toString('hex')},previous?{onlyIfMatch:previous.etag}:{onlyIfNew:true})
   return reply({},result.modified?200:409)
  }
  if(typeof data?.password!=='string'||data.password.length>256)return reply({},401)
  const changing=Object.hasOwn(data,'newPassword')
  const record=await readAuth(),roles=record?.data?.roles
  if(!roles)return reply({},428)
  if(changing&&await authenticated(req)!=='admin')return reply({},403)
  let generation=record.data.generation,role
  const error=await checkPassword(()=>{
   const value=verifyKey(data.password,roles.salt)
   const admin=timingSafeEqual(value,Buffer.from(roles.admin,'hex'))
   const member=timingSafeEqual(value,Buffer.from(roles.viewer,'hex'))
   role=admin?'admin':member&&!changing?'viewer':null
   return role
  })
  if(error)return error
  if(changing){
   const next=data.newPassword
   if(typeof next!=='string'||next.length>256||!validPassword(next)||next===data.password)return reply({},400)
   const admin=verifyKey(next,roles.salt).toString('hex')
   if(admin===roles.viewer)return reply({},400)
   generation=randomBytes(16).toString('hex')
   const updated=await database().setJSON(authPath,{...record.data,roles:{...roles,admin},generation},{onlyIfMatch:record.etag})
   if(!updated.modified)return reply({},409)
  }
  const token=randomBytes(32).toString('hex'),age=12*3600
  await database().setJSON(key(token),{expiry:Date.now()+age*1000,generation,role})
  return reply({ok:true},200,cookieHeader(token,age))
}

