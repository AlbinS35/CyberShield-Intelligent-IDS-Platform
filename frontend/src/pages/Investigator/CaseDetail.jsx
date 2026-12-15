import { useState } from 'react'
import { useParams, Link } from 'react-router-dom'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { ArrowLeft, Shield, Send, MessageSquare, FileJson, Activity, CheckCircle2, AlertCircle, Lock } from 'lucide-react'
import toast from 'react-hot-toast'
import { forensicsAPI } from '../../api'

function formatAnchorStatus(anchorStatus) {
  if (anchorStatus === 'CONFIRMED') return 'Confirmed on Bitcoin'
  if (anchorStatus === 'PENDING') return 'Timestamp pending'
  if (anchorStatus === 'LOCAL') return 'Sealed locally'
  if (anchorStatus === 'FAILED') return 'Anchoring failed (sealed locally)'
  return anchorStatus || 'Sealed locally'
}

function shortenHex(hexStr) {
  if (!hexStr || hexStr.length <= 20) return hexStr || '—'
  return `${hexStr.slice(0, 12)}…${hexStr.slice(-8)}`
}

function EventIntegrityRow({ eventItem }) {
  const [verifyState, setVerifyState] = useState({ status: 'idle', message: null })

  const { data: proofData, isLoading, error } = useQuery({
    queryKey: ['event-merkle-proof', eventItem.id],
    queryFn: () => forensicsAPI.eventMerkleProof(eventItem.id).then(r => r.data),
    enabled: !!eventItem.id,
    retry: false,
  })

  const handleVerify = async () => {
    setVerifyState({ status: 'verifying', message: null })
    try {
      const proofResp = await forensicsAPI.eventMerkleProof(eventItem.id)
      const p = proofResp.data
      const verifyResp = await forensicsAPI.verifyMerkleProof({
        leaf: p.leaf,
        proof: p.proof,
        root: p.root,
        batch_id: p.batch?.id,
      })
      const v = verifyResp.data
      if (v?.verified === true && v?.tenant_batch_found !== false) {
        setVerifyState({ status: 'verified', message: 'Unchanged since sealed' })
      } else {
        setVerifyState({ status: 'mismatch', message: 'Mismatch detected' })
      }
    } catch (err) {
      const msg = err?.response?.data?.detail || err?.message || 'Verification failed'
      setVerifyState({ status: 'error', message: msg })
    }
  }

  const isNotBatched = error?.response?.status === 404
  const errorMsg = error?.response?.data?.detail || error?.message

  return (
    <div className="bg-navy-900/60 border border-navy-850 rounded p-3 space-y-2 text-[11px] font-mono">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="text-gray-300">
          Event <span className="text-cyber-cyan">{eventItem.id.slice(0, 8)}…</span>
          {eventItem.source_ip && (
            <span className="text-gray-500"> · {eventItem.source_ip}{eventItem.destination_ip ? ` → ${eventItem.destination_ip}` : ''}</span>
          )}
        </div>
        {proofData && (
          <button
            type="button"
            onClick={handleVerify}
            disabled={verifyState.status === 'verifying'}
            className="px-2.5 py-1 rounded border border-cyber-cyan/40 bg-cyber-cyan/10 text-cyber-cyan hover:bg-cyber-cyan/20 disabled:opacity-50 text-[11px]"
          >
            {verifyState.status === 'verifying' ? 'Verifying...' : 'Verify'}
          </button>
        )}
      </div>

      {isLoading ? (
        <div className="text-gray-500">Checking Merkle batch...</div>
      ) : isNotBatched ? (
        <div className="text-amber-400">Not yet sealed</div>
      ) : error ? (
        <div className="text-red-400 flex items-center gap-1.5">
          <AlertCircle className="w-3.5 h-3.5 shrink-0" />
          <span>{errorMsg || 'Failed to load Merkle proof'}</span>
        </div>
      ) : proofData ? (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-2 text-gray-400">
          <div>
            <span className="text-gray-500">Batch:</span>{' '}
            <span className="text-gray-200">#{proofData.batch?.batch_seq ?? '—'}</span>
          </div>
          <div title={proofData.root}>
            <span className="text-gray-500">Root:</span>{' '}
            <span className="text-gray-200">{shortenHex(proofData.root)}</span>
          </div>
          <div>
            <span className="text-gray-500">Leaves:</span>{' '}
            <span className="text-gray-200">{proofData.batch?.leaf_count ?? '—'}</span>
          </div>
          <div>
            <span className="text-gray-500">Anchor:</span>{' '}
            <span className={proofData.anchor_status === 'CONFIRMED' ? 'text-cyber-green' : 'text-amber-300'}>
              {formatAnchorStatus(proofData.anchor_status)}
            </span>
          </div>
        </div>
      ) : null}

      {verifyState.status === 'verified' && (
        <div className="flex items-center gap-1.5 text-cyber-green">
          <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
          <span>{verifyState.message}</span>
        </div>
      )}
      {verifyState.status === 'mismatch' && (
        <div className="flex items-center gap-1.5 text-red-400">
          <AlertCircle className="w-3.5 h-3.5 shrink-0" />
          <span>{verifyState.message}</span>
        </div>
      )}
      {verifyState.status === 'error' && (
        <div className="flex items-center gap-1.5 text-red-400">
          <AlertCircle className="w-3.5 h-3.5 shrink-0" />
          <span>{verifyState.message}</span>
        </div>
      )}
    </div>
  )
}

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

  const caseEventsMap = new Map()
  if (bundle.network_event?.id) {
    caseEventsMap.set(bundle.network_event.id, {
      id: bundle.network_event.id,
      source_ip: bundle.alert?.source_ip,
      destination_ip: bundle.alert?.destination_ip,
    })
  }
  for (const item of timeline) {
    if (item?.kind === 'NETWORK_EVENT' && item.id && !caseEventsMap.has(item.id)) {
      caseEventsMap.set(item.id, {
        id: item.id,
        source_ip: item.source_ip,
        destination_ip: item.destination_ip,
      })
    }
  }
  const caseEvents = Array.from(caseEventsMap.values())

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

      <div className="glass-card p-5 space-y-3">
        <h3 className="text-xs font-bold uppercase text-gray-400 flex items-center gap-1.5">
          <Lock className="w-4 h-4 text-cyber-cyan" /> Evidence integrity ({caseEvents.length} event{caseEvents.length === 1 ? '' : 's'})
        </h3>
        {caseEvents.length === 0 ? (
          <div className="text-xs font-mono text-amber-400">Not yet sealed</div>
        ) : (
          <div className="space-y-2">
            {caseEvents.map(ev => (
              <EventIntegrityRow key={ev.id} eventItem={ev} />
            ))}
          </div>
        )}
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
