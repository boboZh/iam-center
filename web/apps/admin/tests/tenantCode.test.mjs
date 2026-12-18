import assert from 'node:assert/strict'
import test from 'node:test'
import { previewTenantCode } from '../src/tenantCode.ts'

test('按规范编码预览管理员登录名', () => {
  assert.deepEqual(previewTenantCode(' SHjd '), {
    valid: true, tenantCode: 'shjd', username: 'shjd_admin',
  })
  for (const input of ['a1', 'x'.repeat(20)]) {
    assert.equal(previewTenantCode(input).valid, true)
  }
})

test('拒绝非法及保留编码', () => {
  for (const input of ['', 'a', 'x'.repeat(21), '0a', 'a_b', 'a-b', 'Ka', 'a b',
    ' ADMIN ', 'System', 'platform', 'iam', 'root']) {
    assert.equal(previewTenantCode(input).valid, false, input)
  }
})
