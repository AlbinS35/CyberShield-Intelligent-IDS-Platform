import { useState } from 'react'
import { useParams, Link } from 'react-router-dom'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { ArrowLeft, Shield, Send, MessageSquare, FileJson, Activity } from 'lucide-react'
import toast from 'react-hot-toast'
import { forensicsAPI } from '../../api'

export default function CaseDetail() {
  const { caseId } = useParams()
  const qc = useQueryClient()
  const [body, setBody] = useState('')

  const { data: caseData, isLoading } = useQuery({
    queryKey: ['forensic-case', caseId],
    queryFn: () => forensicsAPI.getCase(caseId).then(r => r.data),
    enabled: !!caseId,
  })

  const { data: comments = [] } = useQuery({
    queryKey: ['forensic-case-comments', caseId],
    queryFn: () => forensicsAPI.caseComments(caseId).then(r => r.data),
    enabled: !!caseId,
  })

  const postComment = useMutation({
    mutationFn: (text) => forensicsAPI.addCaseComment(caseId, { body: text }),
    onSuccess: () => {
      setBody('')
      qc.invalidateQueries({ queryKey: ['forensic-case-comments', caseId] })
      toast.success('Comment posted')
    },
    onError: () => toast.error('Failed to post comment'),
  })

  if (isLoading) {
    return <div className="p-8 text-xs font-mono text-gray-500">Loading forensic case...</div>
  }
  if (!caseData) {
    return <div className="p-8 text-xs font-mono text-cyber-red">Forensic case not found.</div>
  }

  const bundle = caseData.evidence_bundle || {}
  const shap = bundle.shap_attributions || []
  const timeline = bundle.timeline || []
  const containment = bundle.containment_logs || {}

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <Link to="/forensics" className="inline-flex items-center gap-1.5 text-xs font-mono text-gray-500 hover:text-gray-300">
          <ArrowLeft className="w-3.5 h-3.5" /> Forensic Cases
        </Link>
        <span className="text-xs font-mono px-2 py-0.5 rounded border border-cyber-cyan/30 bg-cyber-cyan/10 text-cyber-cyan">
          {caseData.case_number} · {caseData.status}
        </span>
      </div>

      <div className="glass-card p-5 space-y-2">
        <h1 className="text-lg font-bold text-white flex items-center gap-2">
          <Shield className="w-5 h-5 text-cyber-cyan" /> {caseData.title}
        </h1>
        <p className="text-xs text-gray-400">{caseData.description}</p>
        <div className="text-[11px] font-mono text-gray-500 break-all">
          SHA-256: <span className="text-gray-300">{caseData.bundle_sha256 || '—'}</span>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="glass-card p-5 space-y-4">
          <h3 className="text-xs font-bold uppercase text-gray-400 flex items-center gap-1.5">
            <Activity className="w-4 h-4 text-cyber-cyan" /> Evidence Bundle ({timeline.length} timeline events · {(containment.ip_blocks || []).length} blocks)
          </h3>
          {shap.length > 0 && (
            <div className="space-y-1 text-[11px] font-mono">
              <div className="text-gray-400 font-semibold">SHAP Attributions</div>
              {shap.slice(0, 6).map(item => (
                <div key={item.feature} className="flex justify-between text-gray-300">
                  <span>{item.feature}</span>
                  <span>{item.shap_value}</span>
                </div>
              ))}
            </div>
          )}
          <div>
            <div className="text-[11px] font-mono text-gray-400 mb-1 flex items-center gap-1">
              <FileJson className="w-3.5 h-3.5" /> Suricata EVE Snapshot
            </div>
            <pre className="text-[10px] font-mono bg-navy-950 p-3 rounded border border-navy-850 overflow-auto max-h-60 text-gray-300">
              {JSON.stringify(bundle.suricata_eve_json || null, null, 2)}
            </pre>
          </div>
        </div>

        <div className="glass-card p-5 space-y-4 flex flex-col">
          <h3 className="text-xs font-bold uppercase text-gray-400 flex items-center gap-1.5">
            <MessageSquare className="w-4 h-4 text-cyber-cyan" /> Case Thread ({comments.length})
          </h3>
          <div className="space-y-2.5 flex-1 max-h-72 overflow-y-auto">
            {comments.length === 0 ? (
              <div className="text-xs text-gray-500 italic">No comments yet.</div>
            ) : (
              comments.map(c => (
                <div key={c.id} className="bg-navy-900/60 border border-navy-850 rounded p-3 space-y-1">
                  <div className="flex justify-between text-[10px] font-mono text-gray-400">
                    <span>{c.author_name || 'User'} ({c.author_role})</span>
                    <span>{c.created_at ? new Date(c.created_at).toLocaleString() : ''}</span>
                  </div>
                  <div className="text-xs text-gray-200">{c.body}</div>
                </div>
              ))
            )}
          </div>
          <form
            onSubmit={e => {
              e.preventDefault()
              if (body.trim()) postComment.mutate(body.trim())
            }}
            className="flex gap-2"
          >
            <input
              value={body}
              onChange={e => setBody(e.target.value)}
              placeholder="Add investigation note..."
              className="cyber-input flex-1 text-xs"
            />
            <button type="submit" disabled={!body.trim() || postComment.isPending} className="btn-primary text-xs flex items-center gap-1">
              <Send className="w-3.5 h-3.5" /> Send
            </button>
          </form>
        </div>
      </div>
    </div>
  )
}
