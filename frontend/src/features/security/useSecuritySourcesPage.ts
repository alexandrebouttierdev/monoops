import { zodResolver } from '@hookform/resolvers/zod'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { useNow } from '../../hooks/useNow'
import { securityModuleQueryKey, useSecuritySources } from '../../hooks/useSecuritySources'
import { useSession } from '../../hooks/useSession'
import {
  deleteSecuritySource,
  testSecuritySource,
  updateSecurityRetention,
  updateSecuritySource,
  type SecuritySource,
} from '../../lib/api/securityModule'
import { canManageSecurity } from '../../lib/roles'
import {
  awaitsFirstMessage,
  plural,
  sourceKind,
  sourceProblem,
  sourceState,
  toolNames,
} from '../../lib/securityModule'
import {
  certificateWarning,
  retentionLimits,
  sourceInput,
  sourceTarget,
  sourceToValues,
  testSteps,
  testVerdict,
} from '../../lib/securitySource'
import { securityRetentionSchema, type SecurityRetentionValues } from '../../schemas/securitySource'
import { useSecurityOverview } from './useSecurityOverview'

/** Logic and view model of SecuritySourcesPage; changes are for administrators. */
export function useSecuritySourcesPage() {
  const queryClient = useQueryClient()
  const { user } = useSession()
  const canManage = canManageSecurity(user?.role)
  const { state, data, sources } = useSecuritySources()
  const overview = useSecurityOverview('24h', sources.length > 0)
  const now = new Date(useNow(5_000))
  const refresh = () => queryClient.invalidateQueries({ queryKey: securityModuleQueryKey })

  const test = useMutation({
    mutationFn: (source: SecuritySource) => testSecuritySource(source.id),
  })
  const toggle = useMutation({
    mutationFn: (source: SecuritySource) =>
      updateSecuritySource(
        source.id,
        sourceInput({ ...sourceToValues(source), enabled: !source.enabled }),
      ),
    onSettled: refresh,
  })
  const [pendingDeletion, setPendingDeletion] = useState<{
    id: string
    name: string
    tool: string
  } | null>(null)
  const remove = useMutation({
    mutationFn: deleteSecuritySource,
    onSuccess: () => setPendingDeletion(null),
    onSettled: refresh,
  })

  const find = (id: string, act: (source: SecuritySource) => void) => {
    const source = sources.find((candidate) => candidate.id === id)
    if (source) act(source)
  }
  const testedId = test.variables?.id

  return {
    state,
    canManage,
    empty: data !== undefined && sources.length === 0,
    secretsAvailable: data?.secretsAvailable ?? true,
    limits: data ? retentionLimits(data) : null,
    retentionDays: data?.retentionDays ?? null,
    rows: sources.map((source) => {
      const timeline = overview.data?.timelines.find((item) => item.sourceId === source.id)
      const failing = source.status === 'error'
      return {
        id: source.id,
        name: source.name,
        kind: sourceKind(source),
        target: sourceTarget(source.settings),
        enabled: source.enabled,
        state: sourceState(source, now),
        volume: timeline ? plural(timeline.total, 'alerte') : '—',
        volumeDetail: timeline
          ? 'sur 24 h'
          : source.access === 'bouncer'
            ? 'décisions seulement'
            : awaitsFirstMessage(source)
              ? 'rien reçu encore'
              : 'pas encore lues',
        certificate: certificateWarning(source, now),
        problem: failing ? sourceProblem(source.lastError, source.lastErrorStatus) : null,
        isTesting: test.isPending && testedId === source.id,
        test:
          testedId === source.id && (test.data || test.error)
            ? {
                ok: test.data?.ok ?? false,
                verdict: test.data ? testVerdict(test.data) : 'non lancé',
                steps: test.data ? testSteps(test.data, sourceInput(sourceToValues(source))) : [],
                error: test.error?.message ?? null,
              }
            : null,
      }
    }),
    test: (id: string) => find(id, (source) => test.mutate(source)),
    isTesting: test.isPending,
    toggle: (id: string) => find(id, (source) => toggle.mutate(source)),
    isToggling: toggle.isPending,
    actionError: toggle.error?.message ?? null,
    pendingDeletion,
    askDelete: (id: string) =>
      find(id, ({ name, type }) => {
        remove.reset()
        setPendingDeletion({ id, name, tool: toolNames[type] })
      }),
    cancelDelete: () => setPendingDeletion(null),
    confirmDelete: () => pendingDeletion && remove.mutate(pendingDeletion.id),
    isDeleting: remove.isPending,
    deleteError: remove.error?.message ?? null,
  }
}

export type SecuritySourceRow = ReturnType<typeof useSecuritySourcesPage>['rows'][number]
export type SecuritySourcesPageModel = ReturnType<typeof useSecuritySourcesPage>

/** Days the events are kept; mounted with the stored value. */
export function useSecurityRetention(retentionDays: number) {
  const queryClient = useQueryClient()
  const form = useForm<SecurityRetentionValues>({
    resolver: zodResolver(securityRetentionSchema),
    values: { retentionDays },
    resetOptions: { keepDirtyValues: true },
  })
  const save = useMutation({
    mutationFn: (values: SecurityRetentionValues) => updateSecurityRetention(values.retentionDays),
    onSuccess: (saved) => {
      form.reset(saved)
      return queryClient.invalidateQueries({ queryKey: securityModuleQueryKey })
    },
  })
  return {
    register: form.register,
    error: form.formState.errors.retentionDays?.message ?? save.error?.message ?? null,
    isDirty: form.formState.isDirty,
    isSaving: save.isPending,
    saved: save.isSuccess && !form.formState.isDirty,
    onSubmit: form.handleSubmit((values) => save.mutate(values)),
  }
}
