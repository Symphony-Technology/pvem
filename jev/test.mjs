import assert from 'node:assert/strict';
import { createHash, timingSafeEqual } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
crypto.subtle.timingSafeEqual ??= (a,b) => timingSafeEqual(new Uint8Array(a), new Uint8Array(b));
const {default:worker} = await import(pathToFileURL(resolve(process.argv[2])));
const token = 'a'.repeat(64);
const env = {JEV_TOKEN_SHA256:createHash('sha256').update(token).digest('hex'),MODEL:'test'};
const body = {command:'uptime',target:'dev',floor:'low',why:'test'};
const run = (payload, auth=token) => worker.fetch(new Request('https://test.invalid/classify', {
    method:'POST',headers:{authorization:'Bearer '+auth},body:JSON.stringify(payload)
}),env);
assert.equal((await run(body,'b'.repeat(64))).status,401);
assert.equal((await run({})).status,400);
assert.equal((await run('x'.repeat(9000))).status,413);
env.AI={run:async()=>({response:'{}'})};
assert.equal((await run(body)).status,502);
const verdict={risk:'low',category:'read',mutates:false,touches_secrets:false,reasons:['read']};
env.AI.run=async()=>({response:JSON.stringify(verdict)});
assert.equal((await (await run(body)).json()).risk,'low');
assert.equal((await (await run({...body,floor:'medium'})).json()).risk,'medium');
console.log('Worker auth, input limits, schema and risk floor passed with mock inference');
