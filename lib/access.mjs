import {createHash,randomBytes,timingSafeEqual,scryptSync} from 'node:crypto'
import {getStore} from '@netlify/blobs'
export const database=()=>getStore('jangyu-league-v1')
export const reply=(data,status=200,headers={})=>Response.json(data,{status,headers:{'Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff',...headers}})
export function safePost(req){
  return req.method==='POST' && req.headers.get('origin')===new URL(req.url).origin &&
    req.headers.get('content-type')?.startsWith('application/json') && req.headers.get('X-League-Write')==='1'
}
const digest=s=>createHash('sha256').update(s).digest()
const password=()=>process.env.LEAGUE_PASSWORD||''
const setupHash=()=>process.env.LEAGUE_SETUP_HASH||''
const verifyKey=(pw,salt)=>scryptSync(pw,salt,32,{N:32768,r:8,p:3,maxmem:67108864})
const pin=pw=>/^[0-9]{4}$/.test(pw)
// Separate PIN verification from older password-only deploys.
const pinKey=(pw,salt)=>verifyKey(pw,'jangyu-pin-v1/'+salt)
const validPassword=pw=>pin(pw)||pw.trim().length>=10
const readAuth=()=>database().get('auth/league',{type:'json',consistency:'strong'})
const cookie='__Host-jangyu'
const tokenOf=req=>(req.headers.get('cookie')||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(cookie+'='))?.slice(cookie.length+1)
const key=token=>'session/'+digest(token+':'+password()+':'+setupHash()).toString('hex')
const cookieHeader=(token,age)=>({'Set-Cookie':cookie+'='+token+'; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age='+age})
export const configured=()=>password()?validPassword(password()):/^[0-9a-f]{64}$/.test(setupHash())
export async function authenticated(req){
  const token=tokenOf(req)
  if(!configured()||!token||!/^[a-f0-9]{64}$/.test(token))return false
  const expiry=await database().get(key(token),{consistency:'strong',type:'json'})
  return Number.isSafeInteger(expiry)&&expiry>Date.now()
}
// The league has a single shared credential. Use one counter across all devices.
const failures='auth/login-failures'
const cooldown=5*60*1000
const attempts=()=>database().getWithMetadata(failures,{type:'json',consistency:'strong'})
const blocked=()=>reply({error:'cooldown'},429,{'Retry-After':'300'})
async function checkPassword(matches){
  let record=await attempts()
  if(record?.data.until>Date.now())return blocked()
  if(matches()){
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
  if(body.length>2048)return reply({},413)
  let data
  try{data=JSON.parse(body)}catch{return reply({},400)}
  if(data?.logout===true){
    const token=tokenOf(req)
    if(token)await database().delete(key(token))
    return reply({ok:true},200,cookieHeader('',0))
  }
  if(typeof data?.password!=='string'||data.password.length>256)return reply({},401)
  if(password()){
    if(data.setup)return reply({},409)
    const error=await checkPassword(()=>timingSafeEqual(digest(data.password),digest(password())))
    if(error)return error
  }else if(data.setup){
    if(typeof data.setup!=='string'||!timingSafeEqual(digest(data.setup),Buffer.from(setupHash(),'hex')))return reply({},403)
    if(!validPassword(data.password))return reply({},400)
    if(await readAuth())return reply({},409)
    const salt=randomBytes(24).toString('hex')
    const isPin=pin(data.password)
    const hash=(isPin?pinKey:verifyKey)(data.password,salt).toString('hex')
    const created=await database().setJSON('auth/league',{salt,hash,isPin},{onlyIfNew:true})
    if(!created.modified)return reply({},409)
  }else{
    const saved=await readAuth()
    if(!saved)return reply({},428)
    const error=await checkPassword(()=>timingSafeEqual((saved.isPin?pinKey:verifyKey)(data.password,saved.salt),Buffer.from(saved.hash,'hex')))
    if(error)return error
  }
  const token=randomBytes(32).toString('hex'),age=12*3600
  await database().setJSON(key(token),Date.now()+age*1000)
  return reply({ok:true},200,cookieHeader(token,age))
}
