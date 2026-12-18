import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  Shield,
  Mail,
  KeyRound,
  Lock,
  Eye,
  EyeOff,
  ArrowLeft,
  CheckCircle2,
  AlertTriangle,
  RotateCw,
} from 'lucide-react'
import { authAPI } from '../../api'

const styles = `
  @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500&display=swap');
  .fp-grid-bg {
    background-image:
      linear-gradient(to right, rgba(0,245,255,0.04) 1px, transparent 1px),
      linear-gradient(to bottom, rgba(0,245,255,0.04) 1px, transparent 1px);
    background-size: 40px 40px;
    position: fixed; inset: 0; z-index: -2; pointer-events: none;
  }
  .fp-input {
    width: 100%; padding: 12px 14px 12px 44px;
    background: rgba(255,255,255,0.03);
    border: 1px solid rgba(255,255,255,0.1);
    border-radius: 8px; color: #dce4e4; font-size: 14px;
    outline: none; transition: all 0.25s ease;
    box-sizing: border-box; font-family: inherit;
  }
  .fp-input:focus {
    border-color: rgba(0,245,255,0.5);
    box-shadow: 0 0 0 3px rgba(0,245,255,0.08);
    background: rgba(0,245,255,0.02);
  }
  .fp-input::placeholder { color: rgba(220,228,228,0.3); }
  .fp-btn {
    width: 100%; padding: 13px;
    background: #00F5FF; color: #001a1a;
    font-size: 15px; font-weight: 700;
    border: none; border-radius: 8px; cursor: pointer;
    transition: all 0.25s ease; font-family: inherit;
  }
  .fp-btn:hover { background: #63f7ff; box-shadow: 0 0 24px rgba(0,245,255,0.4); transform: translateY(-1px); }
  .fp-btn:disabled { opacity: 0.6; cursor: not-allowed; transform: none; }
  .fp-btn-ghost {
    background: rgba(255,255,255,0.04);
    border: 1px solid rgba(255,255,255,0.1);
    color: rgba(220,228,228,0.75);
    border-radius: 8px; padding: 9px 12px; font-size: 12px;
    cursor: pointer; display: inline-flex; align-items: center; gap: 6px;
    font-family: inherit; transition: all 0.2s ease;
  }
  .fp-btn-ghost:hover:not(:disabled) { border-color: rgba(0,245,255,0.4); color: #00F5FF; }
  .fp-btn-ghost:disabled { opacity: 0.45; cursor: not-allowed; }
  .fp-gradient-text {
    background: linear-gradient(135deg, #00F5FF 0%, #00E676 100%);
    -webkit-background-clip: text; -webkit-text-fill-color: transparent; background-clip: text;
  }
  .mono { font-family: 'JetBrains Mono', monospace; }
`

const GENERIC_SENT_TEXT =
  'If an active eligible account matches that email, a 6-digit verification code has been sent.'

function evaluatePasswordStrength(pw) {
  if (!pw) {
    return { label: 'Use 10+ characters with letters, numbers, and symbols.', color: 'rgba(220,228,228,0.4)', pct: 0 }
  }
  let score = 0
  if (pw.length >= 10) score += 1
  if (pw.length >= 14) score += 1
  if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score += 1
  if (/\d/.test(pw) && /[^A-Za-z0-9]/.test(pw)) score += 1

  if (pw.length < 10 || /^\d+$/.test(pw)) {
    return { label: 'Weak — minimum 10 characters and not all numbers required.', color: '#FF3366', pct: 25 }
  }
  if (score <= 2) {
    return { label: 'Fair — add uppercase letters or symbols to strengthen.', color: '#FFB800', pct: 60 }
  }
  return { label: 'Strong password.', color: '#00E676', pct: 100 }
}

export default function ForgotPasswordPage() {
  const [step, setStep] = useState('email') // 'email' | 'otp' | 'done'
  const [email, setEmail] = useState('')
  const [otp, setOtp] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [showPass, setShowPass] = useState(false)
  const [countdown, setCountdown] = useState(0)
  const [loading, setLoading] = useState(false)
  const [info, setInfo] = useState('')
  const [error, setError] = useState('')

  useEffect(() => {
    if (countdown <= 0) return undefined
    const timer = setInterval(() => {
      setCountdown((prev) => (prev > 1 ? prev - 1 : 0))
    }, 1000)
    return () => clearInterval(timer)
  }, [countdown])

  const strength = evaluatePasswordStrength(newPassword)

  const handleRequestOtp = async (e) => {
    if (e) e.preventDefault()
    setError('')
    setInfo('')
    setLoading(true)
    try {
      const normalized = email.trim().toLowerCase()
      const res = await authAPI.requestPasswordReset(normalized)
      setEmail(normalized)
      setInfo(res.data?.detail || GENERIC_SENT_TEXT)
      setCountdown(60)
      setStep('otp')
    } catch (err) {
      if (err.response?.status === 429) {
        setError('Too many reset requests. Please wait before trying again.')
      } else {
        setError(err.response?.data?.detail || 'Unable to process request right now.')
      }
    } finally {
      setLoading(false)
    }
  }

  const handleConfirmOtp = async (e) => {
    e.preventDefault()
    setError('')
    setLoading(true)
    try {
      await authAPI.confirmPasswordReset({
        email: email.trim().toLowerCase(),
        otp: otp.trim(),
        new_password: newPassword,
      })
      setOtp('')
      setNewPassword('')
      setStep('done')
    } catch (err) {
      const data = err.response?.data
      if (Array.isArray(data?.new_password)) {
        setError(data.new_password.join(' '))
      } else {
        setError(data?.detail || 'Invalid or expired verification code.')
      }
    } finally {
      setLoading(false)
    }
  }

  return (
    <>
      <style>{styles}</style>
      <div className="fp-grid-bg" />
      <div style={{ minHeight: '100vh', background: '#0B0F1A', display: 'flex', alignItems: 'center', justifyContent: 'center', padding: 24, fontFamily: 'Inter, sans-serif' }}>
        <div style={{ position: 'fixed', top: '30%', left: '50%', transform: 'translateX(-50%)', width: 400, height: 300, background: 'radial-gradient(circle, rgba(0,245,255,0.05) 0%, transparent 70%)', borderRadius: '50%', pointerEvents: 'none' }} />

        <div style={{ width: '100%', maxWidth: 440, position: 'relative' }}>
          <Link to="/" style={{ textDecoration: 'none', display: 'flex', alignItems: 'center', gap: 10, marginBottom: 40, justifyContent: 'center' }}>
            <div style={{ background: 'rgba(0,245,255,0.1)', border: '1px solid rgba(0,245,255,0.3)', borderRadius: 8, padding: 7 }}>
              <Shield size={20} style={{ color: '#00F5FF' }} />
            </div>
            <span style={{ fontSize: 20, fontWeight: 800 }} className="fp-gradient-text">CyberShield</span>
          </Link>

          <div style={{ background: 'rgba(255,255,255,0.02)', border: '1px solid rgba(255,255,255,0.07)', backdropFilter: 'blur(16px)', borderRadius: 16, padding: 36 }}>
            {step === 'email' && (
              <>
                <div style={{ textAlign: 'center', marginBottom: 24 }}>
                  <div style={{ display: 'inline-flex', width: 60, height: 60, borderRadius: '50%', background: 'rgba(0,245,255,0.08)', border: '1px solid rgba(0,245,255,0.2)', alignItems: 'center', justifyContent: 'center', marginBottom: 14 }}>
                    <Mail size={24} style={{ color: '#00F5FF' }} />
                  </div>
                  <h1 style={{ fontSize: 24, fontWeight: 800, color: '#fff', letterSpacing: '-0.02em', marginBottom: 8 }}>Forgot Password?</h1>
                  <p style={{ fontSize: 13, color: 'rgba(220,228,228,0.55)', lineHeight: 1.6 }}>
                    Enter your registered work email to receive a 6-digit verification code.
                  </p>
                </div>

                {error && (
                  <div style={{ display: 'flex', alignItems: 'center', gap: 10, background: 'rgba(255,51,102,0.1)', border: '1px solid rgba(255,51,102,0.25)', borderRadius: 8, padding: '12px 14px', marginBottom: 18 }}>
                    <AlertTriangle size={15} style={{ color: '#FF3366', flexShrink: 0 }} />
                    <span style={{ fontSize: 13, color: '#FF3366' }}>{error}</span>
                  </div>
                )}

                <form onSubmit={handleRequestOtp} style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                  <div>
                    <label style={{ fontSize: 11, fontWeight: 600, color: 'rgba(220,228,228,0.45)', letterSpacing: '0.07em', textTransform: 'uppercase', display: 'block', marginBottom: 8 }}>Work Email</label>
                    <div style={{ position: 'relative' }}>
                      <Mail size={14} style={{ position: 'absolute', left: 14, top: '50%', transform: 'translateY(-50%)', color: 'rgba(220,228,228,0.3)', pointerEvents: 'none' }} />
                      <input className="fp-input" type="email" placeholder="you@organization.com" value={email} onChange={e => setEmail(e.target.value)} required />
                    </div>
                  </div>
                  <button className="fp-btn" type="submit" disabled={loading}>
                    {loading ? 'Sending Code...' : 'Send Verification Code'}
                  </button>
                </form>
              </>
            )}

            {step === 'otp' && (
              <>
                <div style={{ textAlign: 'center', marginBottom: 20 }}>
                  <div style={{ display: 'inline-flex', width: 56, height: 56, borderRadius: '50%', background: 'rgba(0,245,255,0.08)', border: '1px solid rgba(0,245,255,0.2)', alignItems: 'center', justifyContent: 'center', marginBottom: 12 }}>
                    <KeyRound size={22} style={{ color: '#00F5FF' }} />
                  </div>
                  <h1 style={{ fontSize: 22, fontWeight: 800, color: '#fff', letterSpacing: '-0.02em', marginBottom: 6 }}>Enter Verification Code</h1>
                  <p style={{ fontSize: 13, color: 'rgba(220,228,228,0.6)', lineHeight: 1.55 }}>
                    {info || GENERIC_SENT_TEXT}
                  </p>
                </div>

                {error && (
                  <div style={{ display: 'flex', alignItems: 'flex-start', gap: 10, background: 'rgba(255,51,102,0.1)', border: '1px solid rgba(255,51,102,0.25)', borderRadius: 8, padding: '12px 14px', marginBottom: 16 }}>
                    <AlertTriangle size={15} style={{ color: '#FF3366', flexShrink: 0, marginTop: 1 }} />
                    <span style={{ fontSize: 13, color: '#FF3366', lineHeight: 1.45 }}>{error}</span>
                  </div>
                )}

                <form onSubmit={handleConfirmOtp} style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                  <div>
                    <label style={{ fontSize: 11, fontWeight: 600, color: 'rgba(220,228,228,0.45)', letterSpacing: '0.07em', textTransform: 'uppercase', display: 'block', marginBottom: 8 }}>6-Digit Code</label>
                    <div style={{ position: 'relative' }}>
                      <KeyRound size={14} style={{ position: 'absolute', left: 14, top: '50%', transform: 'translateY(-50%)', color: 'rgba(220,228,228,0.3)', pointerEvents: 'none' }} />
                      <input
                        className="fp-input mono"
                        type="text"
                        inputMode="numeric"
                        maxLength={6}
                        placeholder="000000"
                        value={otp}
                        onChange={e => setOtp(e.target.value.replace(/\D/g, '').slice(0, 6))}
                        required
                      />
                    </div>
                  </div>

                  <div>
                    <label style={{ fontSize: 11, fontWeight: 600, color: 'rgba(220,228,228,0.45)', letterSpacing: '0.07em', textTransform: 'uppercase', display: 'block', marginBottom: 8 }}>New Password</label>
                    <div style={{ position: 'relative' }}>
                      <Lock size={14} style={{ position: 'absolute', left: 14, top: '50%', transform: 'translateY(-50%)', color: 'rgba(220,228,228,0.3)', pointerEvents: 'none' }} />
                      <input
                        className="fp-input"
                        style={{ paddingRight: 42 }}
                        type={showPass ? 'text' : 'password'}
                        placeholder="Minimum 10 characters"
                        value={newPassword}
                        onChange={e => setNewPassword(e.target.value)}
                        required
                      />
                      <button
                        type="button"
                        aria-label={showPass ? 'Hide password' : 'Show password'}
                        onClick={() => setShowPass(s => !s)}
                        style={{ position: 'absolute', right: 12, top: '50%', transform: 'translateY(-50%)', background: 'none', border: 'none', color: 'rgba(220,228,228,0.45)', cursor: 'pointer', padding: 2 }}
                      >
                        {showPass ? <EyeOff size={16} /> : <Eye size={16} />}
                      </button>
                    </div>
                    <div style={{ marginTop: 8 }}>
                      <div style={{ height: 4, borderRadius: 4, background: 'rgba(255,255,255,0.08)', overflow: 'hidden', marginBottom: 6 }}>
                        <div style={{ height: '100%', width: `${strength.pct}%`, background: strength.color, transition: 'width 0.2s ease' }} />
                      </div>
                      <span style={{ fontSize: 11, color: strength.color }}>{strength.label}</span>
                    </div>
                  </div>

                  <button className="fp-btn" type="submit" disabled={loading || otp.length !== 6}>
                    {loading ? 'Updating Password...' : 'Reset Password'}
                  </button>
                </form>

                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 16, gap: 8 }}>
                  <button
                    type="button"
                    className="fp-btn-ghost"
                    disabled={countdown > 0 || loading}
                    onClick={() => handleRequestOtp()}
                  >
                    <RotateCw size={12} />
                    {countdown > 0 ? `Resend in ${countdown}s` : 'Resend Code'}
                  </button>
                  <button
                    type="button"
                    className="fp-btn-ghost"
                    onClick={() => { setStep('email'); setOtp(''); setError(''); setInfo('') }}
                  >
                    Change Email
                  </button>
                </div>
              </>
            )}

            {step === 'done' && (
              <div style={{ textAlign: 'center' }}>
                <div style={{ display: 'inline-flex', width: 68, height: 68, borderRadius: '50%', background: 'rgba(0,230,118,0.1)', border: '1px solid rgba(0,230,118,0.3)', alignItems: 'center', justifyContent: 'center', marginBottom: 18 }}>
                  <CheckCircle2 size={30} style={{ color: '#00E676' }} />
                </div>
                <h2 style={{ fontSize: 22, fontWeight: 800, color: '#fff', marginBottom: 10 }}>Password Updated</h2>
                <p style={{ fontSize: 14, color: 'rgba(220,228,228,0.6)', lineHeight: 1.6, marginBottom: 22 }}>
                  Your password reset request has completed. You can now sign in with your updated credentials.
                </p>
                <Link to="/login" className="fp-btn" style={{ display: 'inline-block', textDecoration: 'none', boxSizing: 'border-box' }}>
                  Return to Sign In
                </Link>
              </div>
            )}

            <div style={{ marginTop: 24, paddingTop: 18, borderTop: '1px solid rgba(255,255,255,0.06)', textAlign: 'center' }}>
              <Link to="/login" style={{ color: 'rgba(220,228,228,0.5)', fontSize: 13, textDecoration: 'none', display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                <ArrowLeft size={13} /> Back to Sign In
              </Link>
            </div>
          </div>
        </div>
      </div>
    </>
  )
}
