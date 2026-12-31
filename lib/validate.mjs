import {z} from 'zod'
import {reply} from './access.mjs'
const ident=z.string().regex(/^[a-z0-9]{1,32}$/)
const ids=z.array(ident).max(600)
const score=z.array(z.tuple([z.number().int().min(0).max(3),z.number().int().min(0).max(3)])).max(5)
const games=z.record(z.string().regex(/^[pk]_[a-z0-9]+_[a-z0-9]+$/),score)
const teamTotal=z.object({
 a:z.number().int().min(0).max(5),b:z.number().int().min(0).max(5),
 f:z.number().int().min(0).nullable(),g:z.number().int().min(0).nullable()
})
const prelimGames=z.record(z.string().regex(/^p_[a-z0-9]+_[a-z0-9]+$/),z.union([score,teamTotal]))
const prizeItems=z.array(z.string().min(1).max(60)).min(1).max(5)
const league=z.object({
 showTeamNumber:z.boolean().optional(), awards:z.object({
  main:z.array(prizeItems).max(4),
  events:z.array(z.object({rank:z.number().int().min(1).max(600),items:prizeItems})).max(32)
 }).optional(),
 n:z.number().int().min(1).max(16),k:z.number().int().min(2).max(600),win:z.union([z.literal(2),z.literal(3)]),
 points:z.boolean(),att:ids,entries:z.array(z.object({t:z.number().int().min(1).max(16),id:ident,ids:ids.min(1).max(5),name:z.string().max(60).optional()})).max(600),
 scores:prelimGames,lot:z.record(z.string().regex(/^\d{1,2}$/),ids),manual:z.record(z.string().regex(/^\d{1,2}$/),ids).default({}),
 byes:z.array(z.string().regex(/^\d+-\d+$/)).default([]),
 ko:z.object({seeds:ids,scores:games,winners:z.record(z.string().regex(/^k_\d+_\d+$/),ident).optional()}).nullable()
})
const update=z.object({base:z.number().int().nonnegative(),state:z.object({
  clubVersion:z.literal(1).optional(),infoMode:z.enum(['grade','club','both']).optional(),
  historyLog:z.array(z.object({date:z.string().regex(/^\d{4}-\d{2}-\d{2}$/),kind:z.number().int().min(0).max(4),places:z.array(z.object({team:z.number().int().min(0).max(4),members:z.array(z.object({name:z.string().max(60),id:ident,club:z.number().int().min(0).max(4)})).max(5)})).max(4)})).max(1500).optional(),
  announcement:z.string().max(3000).optional(),gradeBasis:z.enum(["g","r"]).optional(),date:z.string().regex(/^\d{4}-\d{2}-\d{2}$/),mode:z.number().int().min(0).max(3),
  members:z.array(z.object({h1:z.number().int().min(0).max(4).optional(),h2:z.number().int().min(0).max(4).optional(),id:ident,name:z.string().min(1).max(60),g:z.string().regex(/^(미분류|[1-9]부|1[012]부)$/),r:z.string().max(60)})).max(600),
  leagues:z.union([z.tuple([league,league]),z.tuple([league,league,league,league])])
})})

export function parseState(value){
  const changes=update.safeParse(value)
  if(!changes.success)return reply({error:'format'},422)
  const {base,state}=changes.data
  if(state.mode>=state.leagues.length)return reply({error:'mode'},422)
  const formats=[{min:1,max:1,games:1},{min:3,max:5,games:5},{min:2,max:3,games:3},{min:2,max:4,games:3}]
  const roster=new Set(state.members.map(m=>m.id))
  if(roster.size!==state.members.length)return reply({error:'members'},422)
  for(const [i,l] of state.leagues.entries()){
    const {min,max,games}=formats[i]
    for(const item of Object.values(l.scores)){
      if(Array.isArray(item)){
        if(item.length>games)return reply({error:'match'},422)
        continue
      }
      const {a,b,f,g}=item
      if(i===0||(l.points?a+b!==games:Math.max(a,b)!==(games+1)/2||a===b))return reply({error:'match'},422)
      if(f===null&&g===null)continue
      if(f===null||g===null||!Number.isSafeInteger(f)||!Number.isSafeInteger(g))return reply({error:'sets'},422)
    }
    const attendees=new Set(l.att),assigned=l.entries.flatMap(e=>e.ids),entrants=new Set(l.entries.map(e=>e.id))
    if(l.att.some(x=>!roster.has(x))||attendees.size!==l.att.length||assigned.some(x=>!attendees.has(x))||assigned.length!==new Set(assigned).size||entrants.size!==l.entries.length||l.entries.some(e=>e.t>l.n||e.ids.length<min||e.ids.length>max||(i>0&&!e.name))||l.ko&&(l.ko.seeds.length!==l.k||l.ko.seeds.some(id=>!entrants.has(id))))return reply({error:'entries'},422)
  }
  return {state,base}
}

