import { z } from 'zod'

/** Confirmation of an update: a major version is typed (API_CONTRACTS.md). */
export function updateConfirmationSchema(version: string, major: boolean) {
  return z.object({
    confirmation: z
      .string()
      .trim()
      .refine((value) => !major || value === version, 'Saisissez exactement le numéro de version'),
  })
}

export type UpdateConfirmationValues = { confirmation: string }
