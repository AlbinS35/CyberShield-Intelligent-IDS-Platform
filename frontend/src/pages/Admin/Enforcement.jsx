import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Shield, Server, Ban, Plus, Trash2 } from 'lucide-react'
import toast from 'react-hot-toast'
import { systemAPI } from '../../api'

const CMD_STATUS_CLASS = {
  QUEUED:   'bg-amber-500/15 text-amber-300 border-amber-500/30',
  APPLIED:  'bg-cyber-green/15 text-cyber-green border-cyber-green/30',
  FAILED:   'bg-red-500/15 text-red-400 border-red-500/30',
  EXPIRED:  'bg-gray-500/15 text-gray-400 border-gray-500/30',
  REJECTED: 'bg-red-500/15 text-red-400 border-red-500/30',
}

export default function Enforcement() {
  const qc = useQueryClient()
  const [ipOrCidr, setIpOrCidr] = useState('')
  const [reason, setReason] = useState('')

  const { data: agents = [], isLoading: agentsLoading, error: agentsErr } = useQuery({
    queryKey: ['enforcement-agents'],
    queryFn: () => systemAPI.agents().then(r => r.data),
  })

  const { data: commands = [], isLoading: cmdsLoading, error: cmdsErr } = useQuery({
    queryKey: ['enforcement-commands'],
    queryFn: () => systemAPI.blockCommands().then(r => r.data),
  })

  const { data: allowlist = [], isLoading: allowLoading, error: allowErr } = useQuery({
    queryKey: ['enforcement-allowlist'],
    queryFn: () => systemAPI.allowlist().then(r => r.data),
  })

  const addMutation = useMutation({
    mutationFn: (payload) => systemAPI.addAllowlist(payload),
    onSuccess: () => {
      setIpOrCidr('')
      setReason('')
      qc.invalidateQueries({ queryKey: ['enforcement-allowlist'] })
      toast.success('Added to IP allowlist')
    },
    onError: (err) => {
      toast.error(err?.response?.data?.detail || 'Failed to add allowlist entry')
    },
  })

  const removeMutation = useMutation({
    mutationFn: (id) => systemAPI.removeAllowlist(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['enforcement-allowlist'] })
      toast.success('Removed from IP allowlist')
    },
    onError: () => toast.error('Failed to remove allowlist entry'),
  })

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-lg font-bold text-white flex items-center gap-2">
          <Shield className="w-5 h-5 text-cyber-cyan" /> Firewall Enforcement & Allowlist
        </h1>
        <p className="text-xs text-gray-400 mt-1">
          Tenant-scoped enforcement agents, recent block commands, and protected IPs/CIDRs.
        </p>
      </div>

      {/* Enforcement Agents */}
      <div className="glass-card p-5 space-y-3">
        <h2 className="text-xs font-bold uppercase text-gray-400 flex items-center gap-1.5">
          <Server className="w-4 h-4 text-cyber-cyan" /> Enforcement Agents ({agents.length})
        </h2>
        {agentsLoading ? (
          <div className="text-xs font-mono text-gray-500">Loading agents...</div>
        ) : agentsErr ? (
          <div className="text-xs font-mono text-red-400">Failed to load enforcement agents.</div>
        ) : agents.length === 0 ? (
          <div className="text-xs text-gray-500 italic">No enforcement agents registered (simulated mode active).</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="text-[10px] uppercase text-gray-500 border-b border-navy-800">
                <tr>
                  <th className="py-2 pr-4">Name</th>
                  <th className="py-2 pr-4">Status</th>
                  <th className="py-2">Last Seen</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-850">
                {agents.map(a => (
                  <tr key={a.id}>
                    <td className="py-2 pr-4 text-gray-200">{a.name}</td>
                    <td className="py-2 pr-4">
                      <span className={a.is_active ? 'text-cyber-green' : 'text-red-400'}>
                        {a.is_active ? 'Active' : 'Disabled'}
                      </span>
                    </td>
                    <td className="py-2 text-gray-400">
                      {a.last_seen ? new Date(a.last_seen).toLocaleString() : 'Never'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* IP Allowlist */}
      <div className="glass-card p-5 space-y-4">
        <h2 className="text-xs font-bold uppercase text-gray-400 flex items-center gap-1.5">
          <Shield className="w-4 h-4 text-cyber-green" /> Protected IP Allowlist ({allowlist.length})
        </h2>
        <form
          onSubmit={e => {
            e.preventDefault()
            if (ipOrCidr.trim()) {
              addMutation.mutate({ ip_or_cidr: ipOrCidr.trim(), reason: reason.trim() })
            }
          }}
          className="flex flex-wrap gap-2"
        >
          <input
            value={ipOrCidr}
            onChange={e => setIpOrCidr(e.target.value)}
            placeholder="IP or CIDR (e.g. 203.0.113.10 or 198.51.100.0/24)"
            className="cyber-input text-xs flex-1 min-w-[220px]"
          />
          <input
            value={reason}
            onChange={e => setReason(e.target.value)}
            placeholder="Reason (e.g. ISP gateway / GST portal)"
            className="cyber-input text-xs flex-1 min-w-[200px]"
          />
          <button
            type="submit"
            disabled={!ipOrCidr.trim() || addMutation.isPending}
            className="btn-primary text-xs flex items-center gap-1"
          >
            <Plus className="w-3.5 h-3.5" /> Add
          </button>
        </form>

        {allowLoading ? (
          <div className="text-xs font-mono text-gray-500">Loading allowlist...</div>
        ) : allowErr ? (
          <div className="text-xs font-mono text-red-400">Failed to load allowlist.</div>
        ) : allowlist.length === 0 ? (
          <div className="text-xs text-gray-500 italic">No tenant allowlist entries configured.</div>
        ) : (
          <div className="space-y-2">
            {allowlist.map(item => (
              <div key={item.id} className="flex items-center justify-between gap-3 bg-navy-900/60 border border-navy-850 rounded px-3 py-2 text-xs font-mono">
                <div>
                  <span className="text-cyber-cyan">{item.ip_or_cidr}</span>
                  {item.reason && <span className="text-gray-400 ml-2">— {item.reason}</span>}
                </div>
                <button
                  type="button"
                  onClick={() => removeMutation.mutate(item.id)}
                  disabled={removeMutation.isPending}
                  className="text-red-400 hover:text-red-300 p-1"
                  title="Remove allowlist entry"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Recent Block Commands */}
      <div className="glass-card p-5 space-y-3">
        <h2 className="text-xs font-bold uppercase text-gray-400 flex items-center gap-1.5">
          <Ban className="w-4 h-4 text-red-400" /> Recent Block Commands ({commands.length})
        </h2>
        {cmdsLoading ? (
          <div className="text-xs font-mono text-gray-500">Loading block commands...</div>
        ) : cmdsErr ? (
          <div className="text-xs font-mono text-red-400">Failed to load block commands.</div>
        ) : commands.length === 0 ? (
          <div className="text-xs text-gray-500 italic">No block commands recorded yet.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="text-[10px] uppercase text-gray-500 border-b border-navy-800">
                <tr>
                  <th className="py-2 pr-4">Target IP</th>
                  <th className="py-2 pr-4">Status</th>
                  <th className="py-2 pr-4">Agent</th>
                  <th className="py-2 pr-4">Expires</th>
                  <th className="py-2">Reason</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-850">
                {commands.map(cmd => (
                  <tr key={cmd.id}>
                    <td className="py-2 pr-4 text-gray-200">{cmd.ip}</td>
                    <td className="py-2 pr-4">
                      <span className={`text-[10px] px-2 py-0.5 rounded border ${CMD_STATUS_CLASS[cmd.status] || 'text-gray-300 border-navy-700'}`}>
                        {cmd.status}
                      </span>
                    </td>
                    <td className="py-2 pr-4 text-gray-400">{cmd.agent_name || '—'}</td>
                    <td className="py-2 pr-4 text-gray-400">
                      {cmd.expires_at ? new Date(cmd.expires_at).toLocaleString() : '—'}
                    </td>
                    <td className="py-2 text-gray-400 max-w-xs truncate">{cmd.reason || cmd.result_message || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}
