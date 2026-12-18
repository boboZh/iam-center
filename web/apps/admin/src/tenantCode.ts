const reservedCodes = new Set(['admin', 'system', 'platform', 'iam', 'root'])

/** 表单本地校验及只读预览。可用性仍需由平台接口确认。 */
export function previewTenantCode(input: string) {
  const value = input.trim()
  if (!/^[A-Za-z][A-Za-z0-9]{1,19}$/.test(value)) {
    return { valid: false, message: '请输入 2～20 位英文字母或数字，以字母开头' } as const
  }
  const tenantCode = value.toLowerCase()
  if (reservedCodes.has(tenantCode)) {
    return { valid: false, message: '该编码为系统保留编码，请更换' } as const
  }
  return { valid: true, tenantCode, username: tenantCode + '_admin' } as const
}
