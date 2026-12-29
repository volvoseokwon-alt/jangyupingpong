import {reply,login,authenticated,safePost} from './lib/access.mjs'
import {parseState} from './lib/validate.mjs'
const archiveId=/^\d{4}-\d\d-\d\d_\d{13}_\d+$/
const source='https://jangyu-wed-league.netlify.app'
const schema=[
 'CREATE TABLE IF NOT EXISTS records(id TEXT PRIMARY KEY,body TEXT NOT NULL,rev INTEGER NOT NULL)',
 'CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY,generation TEXT NOT NULL,expires INTEGER NOT NULL)',
 'CREATE TABLE IF NOT EXISTS attempts(id INTEGER PRIMARY KEY,n INTEGER NOT NULL,until INTEGER NOT NULL)'
]
let ready
async function migrate(db,password,auth){
 // Only an explicit first import can contact the original site. Never follow redirects.
 const headers={'Content-Type':'application/json','Origin':source,'X-League-Write':'1'}
 const response=await fetch(source+'/api/session',{method:'POST',headers,body:JSON.stringify({password}),redirect:'manual'})
 if(!response.ok)return reply({},[401,429].includes(response.status)?response.status:502)
 const session=response.headers.get('set-cookie')?.split(';')[0]
 if(!/^__Host-jangyu=[a-f0-9]{64}$/.test(session||''))return reply({},502)
 const read=async path=>{
  const r=await fetch(source+'/api/league'+path,{headers:{Cookie:session},redirect:'manual'})
  if(!r.ok)throw Error('read')
  return r.json()
 }
 try{
  const current=await read('')
  if(!current.revision||!current.state||parseState({state:current.state,base:0}) instanceof Response)return reply({},422)
  const {ids}=await read('?archive=list')
  if(!Array.isArray(ids)||!ids.every(id=>archiveId.test(id)))return reply({},502)
  // Stage immutable history first. No session or partial current state is exposed on failure.
  const existing=await db.prepare("SELECT id FROM records WHERE id LIKE 'archive/%'").all()
  const done=new Set(existing.results.map(row=>row.id.slice(8)))
  const missing=ids.filter(id=>!done.has(id))
  for(const id of missing.slice(0,25)){
   const old=await read('?archive='+id)
   if(!old.state||!old.revision)throw Error('archive')
   await db.prepare('INSERT OR IGNORE INTO records VALUES(?,?,?)').bind('archive/'+id,JSON.stringify(old),old.revision).run()
  }
  if(missing.length>25)return reply({},425)
  if((await read('?revision='+current.revision)).revision!==current.revision)return reply({},409)
  await db.batch([db.prepare("INSERT INTO records VALUES('auth',?,0)").bind(JSON.stringify(auth)),db.prepare("INSERT INTO records VALUES('current',?,?)").bind(JSON.stringify(current),current.revision)])
 }finally{
  await fetch(source+'/api/session',{method:'POST',headers:{...headers,Cookie:session},body:'{"logout":true}',redirect:'manual'}).catch(()=>{})
 }
}
async function league(req,db){
 if(!await authenticated(req,db))return reply({},401)
 const params=new URL(req.url).searchParams
 if(req.method==='GET'){
  const id=params.get('archive')
  if(id==='list'){
   const rows=await db.prepare("SELECT id FROM records WHERE id LIKE 'archive/%' ORDER BY id DESC").all()
   return reply({ids:rows.results.map(x=>x.id.slice(8))})
  }
  if(id&&!archiveId.test(id))return reply({},400)
  const row=await db.prepare("SELECT CASE WHEN rev=? THEN json_object('revision',rev,'at',json_extract(body,'$.at')) ELSE body END AS data FROM records WHERE id=?").bind(id?-1:Number(params.get('revision'))||0,id?'archive/'+id:'current').first()
  return row?reply(JSON.parse(row.data)):reply({},404)
 }
 if(!safePost(req))return reply({},403)
 const raw=await req.text()
 if(new TextEncoder().encode(raw).length>900000)return reply({},413)
 let value
 try{value=JSON.parse(raw)}catch{return reply({},400)}
 const parsed=parseState(value)
 if(parsed instanceof Response)return parsed
 const {state,base}=parsed,revision=base+1,at=Date.now()
 const [,result]=await db.batch([
  db.prepare("INSERT OR IGNORE INTO records SELECT 'archive/'||json_extract(body,'$.state.date')||'_'||json_extract(body,'$.at')||'_'||rev,body,rev FROM records WHERE id='current' AND rev=? AND (?=1 OR json_extract(body,'$.state.date')<>?)").bind(base,value.archive===true?1:0,state.date),
  db.prepare("UPDATE records SET body=?,rev=? WHERE id='current' AND rev=?").bind(JSON.stringify({state,revision,at}),revision,base)
 ])
 return result.meta.changes?reply({revision,at}):reply({},409)
}
export default {async fetch(req,{DB}){
 try{
  if(!ready)ready=DB.batch(schema.map(sql=>DB.prepare(sql))).catch(err=>{ready=null;throw err})
  await ready
  const path=new URL(req.url).pathname
  if(path==='/api/session')return await login(req,DB,migrate)
  if(path==='/api/league')return await league(req,DB)
  return reply({},404)
 }catch{return reply({},503)}
}}
