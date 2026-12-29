import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { api } from '../lib/api'
import { Input } from './ui/input'
import { Label } from './ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from './ui/select'
import { QueryGate } from './query-gate'

interface UserRow {
  id: string
  userName?: string
  username?: string
  userType?: string
  enabled?: boolean
}

/** Picks the one user who reviews a campaign. An external or disabled account
 * cannot be that reviewer, so none is offered. */
export function ReviewerPicker({ value, onChange }: { value: string; onChange: (id: string) => void }) {
  const { t } = useTranslation()
  const [search, setSearch] = useState('')
  const [pickedName, setPickedName] = useState('')
  const users = useQuery({
    queryKey: ['campaign-reviewer-users', search],
    queryFn: async () => {
      const params = new URLSearchParams({ limit: '50' })
      if (search) params.set('search', search)
      const rows = await api.get<UserRow[]>(`/api/v1/identity/users?${params.toString()}`)
      return (Array.isArray(rows) ? rows : [])
        .filter((u) => u.userType !== 'external' && u.enabled !== false)
        .map((u) => ({ id: u.id, name: u.userName || u.username || u.id }))
    },
  })
  const label = t('pages.certCampaigns.createDialog.reviewer')

  return (
    <div className="space-y-2">
      <Label>{label}</Label>
      <Input
        aria-label={t('pages.certCampaigns.createDialog.reviewerSearch')}
        placeholder={t('pages.certCampaigns.createDialog.reviewerSearch')}
        value={search}
        onChange={(e) => setSearch(e.target.value)}
      />
      <QueryGate query={users} resource={label}>
        {(found) => {
          const options = found ?? []
          // The chosen user stays listed while another search is typed.
          const shown = value && !options.some((o) => o.id === value) ? [{ id: value, name: pickedName }, ...options] : options
          return (
            <Select
              value={value}
              onValueChange={(id) => {
                setPickedName(shown.find((o) => o.id === id)?.name ?? id)
                onChange(id)
              }}
            >
              <SelectTrigger aria-label={label}>
                <SelectValue placeholder={label} />
              </SelectTrigger>
              <SelectContent>
                {shown.map((o) => (
                  <SelectItem key={o.id} value={o.id}>{o.name}</SelectItem>
                ))}
              </SelectContent>
            </Select>
          )
        }}
      </QueryGate>
    </div>
  )
}
