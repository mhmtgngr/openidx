import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Button } from './ui/button'
import { Badge } from './ui/badge'
import { Textarea } from './ui/textarea'
import { Card, CardContent, CardHeader, CardTitle } from './ui/card'
import { LoadingSpinner } from './ui/loading-spinner'
import { QueryError } from './query-error'
import { api } from '../lib/api'
import { useToast } from '../hooks/use-toast'
import type { AgentSettings } from './agent-updates-section'

// TPM attestation of the device key (internal/access/agent_tpm.go). The server
// records it and refuses nothing on it, and these surfaces say so.

export interface TPMAttestation {
  status: string
  reason?: string
  manufacturer?: string
  checked_at?: string
}

const reasonKeys = {
  not_reported: 'pages.agentFleet.tpm.reasons.notReported',
  no_tpm: 'pages.agentFleet.tpm.reasons.noTpm',
  key_not_in_tpm: 'pages.agentFleet.tpm.reasons.keyNotInTpm',
  tpm_error: 'pages.agentFleet.tpm.reasons.tpmError',
  activation_failed: 'pages.agentFleet.tpm.reasons.activationFailed',
  proof_invalid: 'pages.agentFleet.tpm.reasons.proofInvalid',
  key_mismatch: 'pages.agentFleet.tpm.reasons.keyMismatch',
  key_attributes: 'pages.agentFleet.tpm.reasons.keyAttributes',
  no_trusted_roots: 'pages.agentFleet.tpm.reasons.noTrustedRoots',
  no_ek_certificate: 'pages.agentFleet.tpm.reasons.noEkCertificate',
  ek_chain_untrusted: 'pages.agentFleet.tpm.reasons.ekChainUntrusted',
  roots_unreadable: 'pages.agentFleet.tpm.reasons.rootsUnreadable',
} as const

// TPMAttestationCell is one device's result. Anything the server did not call
// verified or not available is shown as unverified.
export function TPMAttestationCell({ attestation }: { attestation?: TPMAttestation }) {
  const { t } = useTranslation()
  if (!attestation) return <span className="text-muted-foreground">—</span>
  const reason = reasonKeys[attestation.reason as keyof typeof reasonKeys]
  return (
    <div title={attestation.checked_at ? new Date(attestation.checked_at).toLocaleString() : undefined}>
      {attestation.status === 'verified' ? (
        <Badge variant="outline">{t('pages.agentFleet.tpm.verified')}</Badge>
      ) : (
        <Badge variant="secondary">
          {attestation.status === 'not_available'
            ? t('pages.agentFleet.tpm.notAvailable')
            : t('pages.agentFleet.tpm.unverified')}
        </Badge>
      )}
      <div className="text-xs text-muted-foreground max-w-48">
        {reason ? t(reason) : attestation.manufacturer}
      </div>
    </div>
  )
}

// AgentTPMSection is where an administrator names the TPM manufacturers the
// organization trusts.
export function AgentTPMSection() {
  const { t } = useTranslation()
  const { toast } = useToast()
  const queryClient = useQueryClient()
  const { data, isLoading, isError, error } = useQuery({
    queryKey: ['agent-settings'],
    queryFn: () => api.get<AgentSettings>('/api/v1/access/agent/settings'),
  })
  const [roots, setRoots] = useState('')

  useEffect(() => {
    if (data) setRoots(data.tpm_ek_roots ?? '')
  }, [data])

  const save = useMutation({
    mutationFn: () => api.put<AgentSettings>('/api/v1/access/agent/settings', { tpm_ek_roots: roots }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['agent-settings'] })
      queryClient.invalidateQueries({ queryKey: ['agent-fleet'] })
      toast({ title: t('pages.agentFleet.tpm.saved') })
    },
    onError: () => toast({ title: t('pages.agentFleet.tpm.saveFailed'), variant: 'destructive' }),
  })

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('pages.agentFleet.tpm.heading')}</CardTitle>
        <p className="text-sm text-muted-foreground">{t('pages.agentFleet.tpm.intro')}</p>
      </CardHeader>
      <CardContent className="space-y-2">
        {isLoading ? (
          <LoadingSpinner />
        ) : isError ? (
          <QueryError error={error} resource={t('pages.agentFleet.tpm.heading')} />
        ) : (
          <>
            <label htmlFor="agent-tpm-roots" className="text-sm font-medium">
              {t('pages.agentFleet.tpm.rootsLabel')}
            </label>
            <Textarea
              id="agent-tpm-roots"
              rows={5}
              className="font-mono text-xs"
              placeholder="-----BEGIN CERTIFICATE-----"
              value={roots}
              onChange={(e) => setRoots(e.target.value)}
            />
            <p className="text-xs text-muted-foreground">{t('pages.agentFleet.tpm.rootsHint')}</p>
            <Button onClick={() => save.mutate()} disabled={save.isPending}>
              {t('pages.agentFleet.tpm.save')}
            </Button>
          </>
        )}
      </CardContent>
    </Card>
  )
}
