import assert from 'node:assert/strict'
import { test } from 'node:test'
import { Response as WorkerResponse } from 'miniflare'
import { connect } from './mcp-client.ts'
import { startWorker } from './worker.ts'

test('OTP accounts in completion_required finish via register-completion only with explicit TOS consent', async t => {
  const calls: string[] = []
  let completions = 0
  const worker = await startWorker(async request => {
    const path = new URL(request.url).pathname
    calls.push(path)
    const body = request.method === 'POST' ? await request.json() as Record<string, unknown> : {}
    if (path === '/api/auth/native/restart') return WorkerResponse.json({
      csrf_token: 'csrf', flow_state: 'new',
    }, { status: 201 })
    if (path === '/api/auth/native/start') return WorkerResponse.json({
      csrf_token: 'csrf-start', flow_state: 'started',
      password_encryption: { key_id: 1, public_key: 'A'.repeat(64) },
    }, { status: 201 })
    if (path === '/api/auth/native/send-otp') return WorkerResponse.json({
      csrf_token: 'csrf-otp', registration_state: 'otp_sent', password_login_available: false,
    }, { status: 201 })
    if (path === '/api/auth/native/confirm-otp') {
      assert.equal(body.supports_muse_link_transparency, true)
      return WorkerResponse.json({
        csrf_token: 'csrf-confirm', registration_state: 'completion_required',
        masked_contact: 'p***@example.com',
        tos: { clause: [], groups: [], content_version: 'ntm_create_account:test_v1' },
      })
    }
    if (path === '/api/auth/native/register-completion') {
      completions++
      assert.equal(body.first_name, 'Taro')
      assert.equal(body.last_name, 'Yamada')
      assert.equal(body.date_of_birth, '1990-01-01')
      assert.equal(body.tos_content_version, 'ntm_create_account:test_v1')
      assert.equal(body.remember_device, true)
      return WorkerResponse.json({ auth_meta_session: { frl_access_token: 'frl' } })
    }
    if (path === '/hatch/login') {
      assert.equal(body.frl_access_token, 'frl')
      return WorkerResponse.json({ access_token: 'user-session', abra_user_id: 'user' })
    }
    if (path === '/hatch/device_token/mint') {
      assert.equal(body.sdk_token, 'mgst_' + 'A'.repeat(43))
      return WorkerResponse.json({ access_token: 'device-access', refresh_token: 'device-refresh' })
    }
    if (path === '/device_token/refresh') return WorkerResponse.json({ access_token: 'verified-access', refresh_token: 'verified-refresh' })
    return new WorkerResponse(null, { status: 404 })
  }, { MUSE_NODE_ID: undefined, MUSE_REFRESH_TOKEN: undefined })
  t.after(() => worker.close())
  const admin = await connect(new URL('/mcp', worker.url), 'MCP_ADMIN_TOKEN-test')
  t.after(() => admin.close())
  const issued = await admin.callTool({ name: 'create_browser_setup_link', arguments: { sessionId: 'same-chat' } })
  const url = new URL(String((issued.structuredContent as Record<string, unknown>).url))
  const submit = (target: URL, body: URLSearchParams, cookie?: string) => fetch(target, {
    method: 'POST', redirect: 'manual',
    headers: { Origin: worker.url.origin, 'Content-Type': 'application/x-www-form-urlencoded', ...(cookie ? { Cookie: cookie } : {}) },
    body,
  })
  const started = await submit(url, new URLSearchParams({ contact: 'person@example.com', region: 'JP' }))
  assert.equal(started.status, 303)
  const cookie = started.headers.get('Set-Cookie')!.split(';')[0]
  const form = new URL('/v1/setup/browser?lang=en', worker.url)
  const otp = await submit(form, new URLSearchParams({ action: 'otp', code: '123456' }), cookie)
  assert.equal(otp.status, 303)
  const completionPage = await (await fetch(form, { headers: { Cookie: cookie } })).text()
  assert.match(completionPage, /Date of birth/)
  assert.match(completionPage, /ntm_create_account:test_v1/)
  assert.match(completionPage, /tos_agree/)
  assert.doesNotMatch(completionPage, /device-refresh|user-session/)
  const refused = await submit(form, new URLSearchParams({
    action: 'completion', first_name: 'Taro', last_name: 'Yamada', date_of_birth: '1990-01-01',
  }), cookie)
  assert.equal(refused.status, 400)
  assert.equal(completions, 0)
  const completed = await submit(form, new URLSearchParams({
    action: 'completion', first_name: 'Taro', last_name: 'Yamada', date_of_birth: '1990-01-01', tos_agree: 'on',
  }), cookie)
  assert.equal(completed.status, 303)
  assert.equal(completions, 1)
  assert.ok(calls.includes('/hatch/login'))
  assert.ok(calls.includes('/hatch/device_token/mint'))
  assert.ok(calls.includes('/device_token/refresh'))
  const done = await (await fetch(form, { headers: { Cookie: cookie } })).text()
  assert.match(done, /Setup complete/)
  assert.doesNotMatch(done, /Taro|Yamada|1990-01-01|device-refresh/)
  assert.equal(((await admin.callTool({ name: 'get_setup_status' })).structuredContent as Record<string, unknown>).deviceConfigured, true)
})
