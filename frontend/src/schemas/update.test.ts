import { describe, expect, it } from 'vitest'
import { updateConfirmationSchema } from './update'

describe('updateConfirmationSchema', () => {
  it('asks for the number of a major version', () => {
    const schema = updateConfirmationSchema('4.0.0', true)
    expect(schema.safeParse({ confirmation: ' 4.0.0 ' }).success).toBe(true)
    expect(schema.safeParse({ confirmation: '4.0' }).success).toBe(false)
    expect(schema.safeParse({ confirmation: '' }).success).toBe(false)
  })

  it('asks for nothing otherwise', () => {
    expect(updateConfirmationSchema('3.3.0', false).safeParse({ confirmation: '' }).success).toBe(
      true,
    )
  })
})
