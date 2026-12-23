import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Shield, Globe, Monitor, Loader2, AlertCircle, CheckCircle2, XCircle } from 'lucide-react'
import { Button } from './ui/button'
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from './ui/card'
import { Switch } from './ui/switch'
import { Badge } from './ui/badge'
import { Label } from './ui/label'
import { Input } from './ui/input'
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogFooter,
} from './ui/dialog'
import { api } from '../lib/api'
import { useToast } from '../hooks/use-toast'

interface ServiceFeature {
  id: string
  route_id: string
  feature_name: string
  enabled: boolean
  status: string
  health_status: string
  error_message?: string
  enabled_at?: string
}

interface ServiceStatus {
  route_id: string
  route_name: string
  route_type: string
  features: Record<string, ServiceFeature>
  overall_health: string
}

interface ServiceFeaturePanelProps {
  routeId: string
  routeType: string
  onUpdate?: () => void
}

const FeatureIcon = ({ feature }: { feature: string }) => {
  switch (feature) {
    case 'ziti':
      return <Shield className="h-5 w-5 text-blue-500" />
    case 'browzer':
      return <Globe className="h-5 w-5 text-green-500" />
    case 'guacamole':
      return <Monitor className="h-5 w-5 text-purple-500" />
    default:
      return null
  }
}

const HealthBadge = ({ status }: { status: string }) => {
  const { t } = useTranslation()
  switch (status) {
    case 'healthy':
      return <Badge variant="default" className="bg-green-500"><CheckCircle2 className="h-3 w-3 mr-1" />{t('pages.proxyRoutes.serviceFeatures.health.healthy')}</Badge>
    case 'degraded':
      return <Badge variant="default" className="bg-yellow-500"><AlertCircle className="h-3 w-3 mr-1" />{t('pages.proxyRoutes.serviceFeatures.health.degraded')}</Badge>
    case 'unhealthy':
      return <Badge variant="destructive"><XCircle className="h-3 w-3 mr-1" />{t('pages.proxyRoutes.serviceFeatures.health.unhealthy')}</Badge>
    default:
      return <Badge variant="secondary">{t('pages.proxyRoutes.serviceFeatures.health.unknown')}</Badge>
  }
}

export function ServiceFeaturePanel({ routeId, routeType, onUpdate }: ServiceFeaturePanelProps) {
  const queryClient = useQueryClient()
  const { toast } = useToast()
  const { t } = useTranslation()
  const [configModal, setConfigModal] = useState<string | null>(null)
  const [featureConfig, setFeatureConfig] = useState({
    ziti_service_name: '',
    ziti_host: '',
    ziti_port: 0,
    guacamole_protocol: '',
    guacamole_host: '',
    guacamole_port: 22,
    guacamole_username: '',
    guacamole_password: '',
  })

  const { data: serviceStatus, isLoading } = useQuery({
    queryKey: ['service-status', routeId],
    queryFn: async () => {
      return api.get<ServiceStatus>(`/api/v1/access/services/${routeId}/status`)
    },
    refetchInterval: 30000,
  })

  const enableFeature = useMutation({
    mutationFn: async ({ feature, config }: { feature: string; config?: object }) => {
      await api.post(`/api/v1/access/services/${routeId}/features/${feature}/enable`, config || {})
    },
    onSuccess: (_, { feature }) => {
      queryClient.invalidateQueries({ queryKey: ['service-status', routeId] })
      toast({
        title: t('pages.proxyRoutes.serviceFeatures.featureEnabled'),
        description: t('pages.proxyRoutes.serviceFeatures.featureEnabledDesc', { feature }),
      })
      setConfigModal(null)
      onUpdate?.()
    },
    onError: (error: Error) => {
      toast({ title: t('common.error'), description: error.message, variant: 'destructive' })
    },
  })

  const disableFeature = useMutation({
    mutationFn: async (feature: string) => {
      await api.post(`/api/v1/access/services/${routeId}/features/${feature}/disable`)
    },
    onSuccess: (_, feature) => {
      queryClient.invalidateQueries({ queryKey: ['service-status', routeId] })
      toast({
        title: t('pages.proxyRoutes.serviceFeatures.featureDisabled'),
        description: t('pages.proxyRoutes.serviceFeatures.featureDisabledDesc', { feature }),
      })
      onUpdate?.()
    },
    onError: (error: Error) => {
      toast({ title: t('common.error'), description: error.message, variant: 'destructive' })
    },
  })

  const handleToggle = (feature: string, currentlyEnabled: boolean) => {
    if (currentlyEnabled) {
      disableFeature.mutate(feature)
    } else {
      // Show config modal for initial setup
      if (feature === 'ziti' || feature === 'guacamole') {
        setConfigModal(feature)
      } else {
        enableFeature.mutate({ feature })
      }
    }
  }

  const handleEnableWithConfig = () => {
    if (!configModal) return
    enableFeature.mutate({ feature: configModal, config: featureConfig })
  }

  const isRemoteAccessRoute = ['ssh', 'rdp', 'vnc', 'telnet'].includes(routeType)

  if (isLoading) {
    return (
      <Card>
        <CardContent className="flex items-center justify-center py-8">
          <Loader2 className="h-6 w-6 animate-spin" />
        </CardContent>
      </Card>
    )
  }

  const features = serviceStatus?.features || {}

  return (
    <>
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            {t('pages.proxyRoutes.serviceFeatures.title')}
            {serviceStatus && <HealthBadge status={serviceStatus.overall_health} />}
          </CardTitle>
          <CardDescription>
            {t('pages.proxyRoutes.serviceFeatures.description')}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {/* Ziti Feature */}
          <div className="flex items-center justify-between p-4 border rounded-lg">
            <div className="flex items-center gap-3">
              <FeatureIcon feature="ziti" />
              <div>
                <div className="font-medium">{t('pages.proxyRoutes.serviceFeatures.ziti')}</div>
                <div className="text-sm text-muted-foreground">
                  {t('pages.proxyRoutes.serviceFeatures.zitiDesc')}
                </div>
              </div>
            </div>
            <div className="flex items-center gap-3">
              {features.ziti?.enabled && (
                <HealthBadge status={features.ziti.health_status} />
              )}
              <Switch aria-label={t('pages.proxyRoutes.serviceFeatures.ziti')}
                checked={features.ziti?.enabled || false}
                onCheckedChange={() => handleToggle('ziti', features.ziti?.enabled || false)}
                disabled={enableFeature.isPending || disableFeature.isPending}
              />
            </div>
          </div>

          {/* BrowZer Feature (only if Ziti is enabled) */}
          <div data-feature="browzer" className={`flex items-center justify-between p-4 border rounded-lg ${!features.ziti?.enabled ? 'opacity-50' : ''}`}>
            <div className="flex items-center gap-3">
              <FeatureIcon feature="browzer" />
              <div>
                <div className="font-medium">{t('pages.proxyRoutes.serviceFeatures.browzer')}</div>
                <div className="text-sm text-muted-foreground">
                  {t('pages.proxyRoutes.serviceFeatures.browzerDesc')}
                </div>
                {features.browzer?.enabled && (
                  // ADR 0005: this path is judged at the tunnel, not per request.
                  <p className="mt-1 text-sm text-amber-700 dark:text-amber-400" role="note">
                    {t('pages.proxyRoutes.serviceFeatures.browzerNote')}
                  </p>
                )}
              </div>
            </div>
            <div className="flex items-center gap-3">
              {features.browzer?.enabled && (
                <HealthBadge status={features.browzer.health_status} />
              )}
              <Switch aria-label={t('pages.proxyRoutes.serviceFeatures.browzer')}
                checked={features.browzer?.enabled || false}
                onCheckedChange={() => handleToggle('browzer', features.browzer?.enabled || false)}
                disabled={!features.ziti?.enabled || enableFeature.isPending || disableFeature.isPending}
              />
            </div>
          </div>

          {/* Guacamole Feature (only for remote access routes) */}
          {isRemoteAccessRoute && (
            <div className="flex items-center justify-between p-4 border rounded-lg">
              <div className="flex items-center gap-3">
                <FeatureIcon feature="guacamole" />
                <div>
                  <div className="font-medium">{t('pages.proxyRoutes.serviceFeatures.guacamole')}</div>
                  <div className="text-sm text-muted-foreground">
                    {t('pages.proxyRoutes.serviceFeatures.guacamoleDesc', { protocol: routeType.toUpperCase() })}
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-3">
                {features.guacamole?.enabled && (
                  <HealthBadge status={features.guacamole.health_status} />
                )}
                <Switch aria-label={t('pages.proxyRoutes.serviceFeatures.guacamole')}
                  checked={features.guacamole?.enabled || false}
                  onCheckedChange={() => handleToggle('guacamole', features.guacamole?.enabled || false)}
                  disabled={enableFeature.isPending || disableFeature.isPending}
                />
              </div>
            </div>
          )}

          {/* Error messages */}
          {Object.values(features).map((feature) =>
            feature.error_message && feature.enabled && (
              <div key={feature.id} className="p-3 bg-red-50 dark:bg-red-950 border border-red-200 dark:border-red-800 rounded-lg">
                {/* Feature name and message are the server's own strings. */}
                <div className="flex items-center gap-2 text-red-600 dark:text-red-400">
                  <AlertCircle className="h-4 w-4" />
                  <span className="font-medium">{feature.feature_name}:</span>
                  <span>{feature.error_message}</span>
                </div>
              </div>
            )
          )}
        </CardContent>
      </Card>

      {/* Config Modal */}
      <Dialog open={configModal !== null} onOpenChange={() => setConfigModal(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {/* The integration's product name stays untranslated. */}
              {t('pages.proxyRoutes.serviceFeatures.configure', { feature: configModal === 'ziti' ? 'OpenZiti' : 'Guacamole' })}
            </DialogTitle>
          </DialogHeader>
          <div className="space-y-4">
            {configModal === 'ziti' && (
              <>
                <div>
                  <Label>{t('pages.proxyRoutes.serviceFeatures.zitiServiceName')}</Label>
                  <Input
                    value={featureConfig.ziti_service_name}
                    onChange={(e) => setFeatureConfig({ ...featureConfig, ziti_service_name: e.target.value })}
                    placeholder={t('pages.proxyRoutes.serviceFeatures.zitiServiceNamePlaceholder')}
                  />
                </div>
                <div>
                  <Label>{t('pages.proxyRoutes.serviceFeatures.targetHost')}</Label>
                  <Input
                    value={featureConfig.ziti_host}
                    onChange={(e) => setFeatureConfig({ ...featureConfig, ziti_host: e.target.value })}
                    placeholder={t('pages.proxyRoutes.serviceFeatures.targetHostPlaceholder')}
                  />
                </div>
                <div>
                  <Label>{t('pages.proxyRoutes.serviceFeatures.targetPort')}</Label>
                  <Input
                    type="number"
                    value={featureConfig.ziti_port || ''}
                    onChange={(e) => setFeatureConfig({ ...featureConfig, ziti_port: parseInt(e.target.value) || 0 })}
                    placeholder={t('pages.proxyRoutes.serviceFeatures.targetPortPlaceholder')}
                  />
                </div>
              </>
            )}
            {configModal === 'guacamole' && (
              <>
                <div>
                  <Label>{t('pages.proxyRoutes.serviceFeatures.protocol')}</Label>
                  <Input
                    value={featureConfig.guacamole_protocol}
                    onChange={(e) => setFeatureConfig({ ...featureConfig, guacamole_protocol: e.target.value })}
                    placeholder="ssh, rdp, vnc, telnet"
                  />
                </div>
                <div>
                  <Label>{t('pages.proxyRoutes.serviceFeatures.host')}</Label>
                  <Input
                    value={featureConfig.guacamole_host}
                    onChange={(e) => setFeatureConfig({ ...featureConfig, guacamole_host: e.target.value })}
                    placeholder={t('pages.proxyRoutes.serviceFeatures.targetHostPlaceholder')}
                  />
                </div>
                <div>
                  <Label>{t('pages.proxyRoutes.serviceFeatures.port')}</Label>
                  <Input
                    type="number"
                    value={featureConfig.guacamole_port || ''}
                    onChange={(e) => setFeatureConfig({ ...featureConfig, guacamole_port: parseInt(e.target.value) || 0 })}
                    placeholder="22"
                  />
                </div>
                <div>
                  <Label>{t('pages.proxyRoutes.serviceFeatures.username')}</Label>
                  <Input
                    value={featureConfig.guacamole_username}
                    onChange={(e) => setFeatureConfig({ ...featureConfig, guacamole_username: e.target.value })}
                    placeholder={t('pages.proxyRoutes.serviceFeatures.preconfiguredPlaceholder')}
                  />
                </div>
                <div>
                  <Label>{t('pages.proxyRoutes.serviceFeatures.password')}</Label>
                  <Input
                    type="password"
                    value={featureConfig.guacamole_password}
                    onChange={(e) => setFeatureConfig({ ...featureConfig, guacamole_password: e.target.value })}
                    placeholder={t('pages.proxyRoutes.serviceFeatures.preconfiguredPlaceholder')}
                  />
                </div>
              </>
            )}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setConfigModal(null)}>
              {t('common.cancel')}
            </Button>
            <Button onClick={handleEnableWithConfig} disabled={enableFeature.isPending}>
              {enableFeature.isPending && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
              {t('pages.proxyRoutes.serviceFeatures.enable')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  )
}
