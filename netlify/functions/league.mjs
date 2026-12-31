import {authenticated,configured,reply,database,safePost} from '../../lib/access.mjs'
import {parseState} from '../../lib/validate.mjs'

export const config={path:'/api/league'}
let lastWrite=Promise.resolve()
export default function league(req){
  if(req.method!=="POST")return handle(req)
  const result=lastWrite.then(()=>handle(req))
  lastWrite=result.then(()=>{},()=>{})
  return result
}
async function handle(req){
  if(!configured())return reply({error:'configuration'},503)
  const role=await authenticated(req)
  if(!role)return reply({},401)
  const db=database(),params=new URL(req.url).searchParams
  if(role!=='admin'&&(req.method!=='GET'||params.has('archive')))return reply({},403)
  const read={type:'json',consistency:'strong'}
  if(req.method==='GET'&&params.has('archive')){
    const id=params.get('archive')
    if(id==='list'){
      const {blobs}=await db.list({prefix:'archive/'})
      return reply({ids:blobs.map(b=>b.key.slice(8)).sort().reverse()})
    }
    if(!/^\d{4}-\d\d-\d\d_\d{13}_\d+$/.test(id))return reply({},400)
    const old=await db.get('archive/'+id,read)
    return old?reply(old):reply({},404)
  }
  const entry=await db.getWithMetadata('current',read)
  const current=entry?.data,version=current?.revision||0
  if(req.method==='GET'){
    const {roster,excluded,corrections}=current?.state?.clubVersion?{}:(await db.get("auth/league",read))
    if(!current)return reply({role,revision:0,roster})
    return reply(params.get('revision')===String(version)?{role,revision:version,at:current.at}:{...current,role,excluded,corrections,roster:current.state.clubVersion?undefined:roster})
  }
  if(!safePost(req))return reply({},403)
  const raw=await req.text()
  if(Buffer.byteLength(raw)>900000)return reply({},413)
  let value
  try{value=JSON.parse(raw)}catch{return reply({},400)}
  const parsed=parseState(value)
  if(parsed instanceof Response)return parsed
  const {state,base}=parsed
  if(base!==version)return reply({},409)
  if(current&&(value.archive===true||state.date!==current.state.date)){
    const id=current.state.date+'_'+current.at+'_'+version
    await db.setJSON('archive/'+id,current,{onlyIfNew:true})
  }
  const at=Date.now(),revision=version+1
  const {modified}=await db.setJSON('current',{revision,at,state},entry?{onlyIfMatch:entry.etag}:{onlyIfNew:true})
  return modified?reply({revision,at}):reply({},409)
}

