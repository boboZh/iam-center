import type { AccountType } from './context'

export const policies = {
  PERSONAL: { min: 8, categories: 3 },
  TENANT_ADMIN: { min: 12, categories: 3 },
  PLATFORM: { min: 16, categories: 4 },
}

export function passwordError(type: AccountType, password: string) {
  const { min, categories } = policies[type]
  if (password.length < min || password.length > 32) return `新密码长度须为 ${min}～32 位。`
  if (/[^A-Za-z0-9!@#$%^&*()_=+\-]/.test(password)) return '新密码中包含不支持的字符。'
  const groups = [/[A-Z]/, /[a-z]/, /[0-9]/, /[!@#$%^&*()_=+\-]/]
  return groups.filter(pattern => pattern.test(password)).length < categories
    ? `新密码至少需要包含 ${categories} 类字符。` : ''
}
