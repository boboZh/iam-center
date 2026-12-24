import test from 'node:test'
import assert from 'node:assert/strict'
import { passwordError } from '../src/password.ts'

test('分账号类型校验长度和类别', () => {
  for (const [type, min] of [['PERSONAL', 8], ['TENANT_ADMIN', 12], ['PLATFORM', 16]]) {
    const valid = 'Ab1!' + 'a'.repeat(min - 4)
    assert.equal(passwordError(type, valid), '')
    assert.ok(passwordError(type, valid.slice(1)))
    assert.ok(passwordError(type, 'ab'.repeat(10)))
    assert.equal(passwordError(type, 'A1!b'.repeat(8)), '')
    assert.ok(passwordError(type, 'A1!b'.repeat(8) + 'a'))
  }
  assert.equal(passwordError('TENANT_ADMIN', 'Abc123'.repeat(2)), '')
  assert.ok(passwordError('PLATFORM', 'Abc123'.repeat(3)))
})

test('字符集合与服务端一致', () => {
  for (const c of '!@#$%^&*()-_=+') assert.equal(passwordError('PERSONAL', 'Abcdefg' + c), '')
  for (const c of ' \n\t\0中文😀?/.,') assert.ok(passwordError('PERSONAL', 'Abcdefg1' + c))
})
