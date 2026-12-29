import {Miniflare,convertV4MiniflareOptions} from 'miniflare'
import assert from 'node:assert/strict'
import {randomUUID} from 'node:crypto'
const pw=randomUUID(),next=randomUUID()
const old={date:'2026-12-23',mode:0,members:[],leagues:Array.from({length:4},()=>({n:6,k:12,win:2,points:false,att:[],entries:[],scores:{},lot:{},manual:{},byes:[],ko:null}))}
const record={state:old,at:1798020000000,revision:5},id='2026-12-23_1798020000000_4'
const mf=new Miniflare(convertV4MiniflareOptions({workers:[{name:'league',modules:true,scriptPath:'dist/worker.js',compatibilityDate:'2026-06-01',d1Databases:['DB'],outboundService:async req=>{
 if(req.url.endsWith('/session'))return Response.json({ok:true},{headers:{'set-cookie':'__Host-jangyu='+'a'.repeat(64)+'; Secure'}})
 return Response.json(req.url.endsWith('archive=list')?{ids:[id]}:record)
}}]}))
let cookie=''
async function call(path,body,status=200){
 const r=await mf.dispatchFetch('https://test.local/api/'+path,{method:body?'POST':'GET',headers:{'Origin':'https://test.local','Content-Type':'application/json','X-League-Write':'1',Cookie:cookie},body:body?JSON.stringify(body):undefined})
 console.log(path,r.status)
 assert.equal(r.status,status)
 if(r.headers.has('set-cookie'))cookie=r.headers.get('set-cookie').split(';')[0]
 return r.json()
}
try{
 await call('league',null,401)
 await call('session',{password:pw},428)
 await call('session',{password:pw,importLeague:true})
 assert.deepEqual(await call('league'),record)
 assert.deepEqual((await call('league?archive=list')).ids,[id])
 await call('league',{base:5,state:{...old,date:'2026-12-30'}})
 await call('league',{base:5,state:old},409)
 assert.equal((await call('league?archive=list')).ids.length,2)
 await call('session',{password:pw,newPassword:next})
 await call('session',{logout:true})
 await call('session',{password:pw},401)
 await call('session',{password:next})
 assert.equal((await call('league?revision=6')).revision,6)
}finally{await mf.dispose()}
