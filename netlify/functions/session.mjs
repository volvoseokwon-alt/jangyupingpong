import {login} from '../../lib/access.mjs'
export default login
export const config={path:'/api/session',rateLimit:{windowLimit:12,windowSize:60,aggregateBy:['ip','domain']}}
