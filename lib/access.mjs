export const reply=(data,status=200,headers={})=>Response.json(data,{status,headers:{'Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff',...headers}})
export const safePost=req=>req.method==='POST' && req.headers.get('origin')===new URL(req.url).origin &&
 req.headers.get('content-type')?.startsWith('application/json') && req.headers.get('X-League-Write')==='1'
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,'0')).join('')
const random=()=>hex(crypto.getRandomValues(new Uint8Array(32)))
const bytes=s=>new TextEncoder().encode(s)
const digest=async s=>hex(await crypto.subtle.digest('SHA-256',bytes(s)))
async function derive(password,salt){
 const k=await crypto.subtle.importKey('raw',bytes(password),'PBKDF2',false,['deriveBits'])
 return hex(await crypto.subtle.deriveBits({name:'PBKDF2',salt:bytes(salt),hash:'SHA-256',iterations:100000},k,256))
}
async function credential(pw){
 const salt=random()
 return {salt,hash:await derive(pw,salt),generation:random()}
}
const cookie='__Host-jangyu'
const sessionId=req=>(req.headers.get('cookie')||'').split(';').map(v=>v.trim()).find(v=>v.startsWith(cookie+'='))?.slice(cookie.length+1)
const cookieHeader=(token,age)=>({'Set-Cookie':cookie+'='+token+'; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age='+age})
export async function authenticated(req,db){
 const token=sessionId(req)
 if(!/^[a-f0-9]{64}$/.test(token||''))return false
 return !!await db.prepare("SELECT 1 FROM sessions s JOIN records a ON a.id='auth' WHERE s.id=? AND s.expires>? AND s.generation=json_extract(a.body,'$.generation')").bind(await digest(token),Date.now()).first()
}
export async function login(req,db,migrate){
 if(!safePost(req))return reply({},403)
 const raw=await req.text()
 if(raw.length>2048)return reply({},413)
 let body
 try{body=JSON.parse(raw)}catch{return reply({},400)}
 if(body?.logout===true){
  await db.prepare('DELETE FROM sessions WHERE id=?').bind(await digest(sessionId(req)||'')).run()
  return reply({ok:true},200,cookieHeader('',0))
 }
 const pw=body?.password,next=body?.newPassword
 const valid=p=>typeof p==='string'&&p.length<=256&&(/^\d{4}$/.test(p)||p.trim().length>=10)
 if(!valid(pw)||body.setup)return reply({},401)
 if(next!==undefined){
  if(!await authenticated(req,db))return reply({},403)
  if(!valid(next)||next===pw)return reply({},400)
 }
 const record=await db.prepare("SELECT body FROM records WHERE id='auth'").first()
 if(!record&&!body.importLeague)return reply({},428)
 const now=Date.now()
 const attempt=await db.prepare("INSERT INTO attempts VALUES(1,1,?) ON CONFLICT(id) DO UPDATE SET n=CASE WHEN until<=? THEN 1 ELSE n+1 END,until=CASE WHEN until<=? THEN excluded.until ELSE until END WHERE n<5 OR until<=? RETURNING n").bind(now+300000,now,now,now).first()
 if(!attempt)return reply({},429,{'Retry-After':'300'})
 let auth
 if(!record&&!body.importLeague)return reply({},428)
 if(!record){
  auth=await credential(pw)
  const failure=await migrate(db,pw,auth)
  if(failure)return failure
 }else{
  auth=JSON.parse(record.body)
  if(!crypto.subtle.timingSafeEqual(bytes(auth.hash),bytes(await derive(pw,auth.salt))))return reply({},401)
  if(next!==undefined){
   auth=await credential(next)
   const result=await db.prepare("UPDATE records SET body=? WHERE id='auth' AND body=?").bind(JSON.stringify(auth),record.body).run()
   if(!result.meta.changes)return reply({},409)
  }
 }
 const token=random(),age=43200
 await db.batch([db.prepare('DELETE FROM attempts'),db.prepare('DELETE FROM sessions WHERE expires<=? OR generation<>?').bind(now,auth.generation),db.prepare('INSERT INTO sessions VALUES(?,?,?)').bind(await digest(token),auth.generation,now+age*1000)])
 return reply({ok:true},200,cookieHeader(token,age))
}
