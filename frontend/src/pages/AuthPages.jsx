import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ShieldCheck } from 'lucide-react';
import api from '../services/api';
import { useAuth } from '../context/AuthContext';
import { createKeyMaterial, deriveLoginSecret } from '../crypto/crypto';

function AuthFrame({ title, subtitle, children }) {
  return <div className="auth-page"><div className="auth-card"><div className="auth-brand"><ShieldCheck size={27}/> SecureShare</div><h1>{title}</h1><p className="muted">{subtitle}</p>{children}</div></div>;
}
export function Register() {
  const [form, setForm] = useState({name:'', email:'', password:''}); const [error,setError]=useState(''); const [busy,setBusy]=useState(false);
  const { accept } = useAuth(); const navigate=useNavigate();
  const change=e=>setForm({...form,[e.target.name]:e.target.value});
  async function submit(e) {
    e.preventDefault(); setError(''); setBusy(true);
    try {
      const keys = await createKeyMaterial(form.password);
      const {data}=await api.post('/auth/register',{...form,...keys,password:await deriveLoginSecret(form.email,form.password)});
      accept(data); navigate('/dashboard');
    } catch(err) { setError(err.response?.data?.message || err.message || 'Registration failed'); }
    finally { setBusy(false); }
  }
  return <AuthFrame title="Create your account" subtitle="Your files are encrypted before they leave your browser.">
    <form onSubmit={submit} className="form-stack">
      <label>Full name<input name="name" value={form.name} onChange={change} required minLength="2" maxLength="80" placeholder="Your name"/></label>
      <label>Email address<input name="email" type="email" value={form.email} onChange={change} required placeholder="you@example.com"/></label>
      <label>Password<input name="password" type="password" value={form.password} onChange={change} required minLength="10" maxLength="128" placeholder="At least 10 characters"/></label>
      <p className="hint">Your password protects your encrypted private-key backup. SecureShare cannot recover your private keys if you forget it.</p>
      {error&&<div className="error">{error}</div>}<button className="btn primary full" disabled={busy}>{busy?'Generating keys…':'Create account'}</button>
    </form><p className="auth-switch">Already registered? <Link to="/login">Sign in</Link></p>
  </AuthFrame>;
}
export function Login() {
  const [form,setForm]=useState({email:'',password:''}); const [error,setError]=useState(''); const [busy,setBusy]=useState(false);
  const {accept}=useAuth(); const navigate=useNavigate();
  async function submit(e) {
    e.preventDefault(); setBusy(true); setError('');
    try { const {data}=await api.post('/auth/login',{email:form.email,password:await deriveLoginSecret(form.email,form.password)}); accept(data); navigate('/dashboard'); }
    catch(err){setError(err.response?.data?.message||'Login failed');} finally{setBusy(false);}
  }
  return <AuthFrame title="Welcome back" subtitle="Sign in to your encrypted workspace.">
    <form onSubmit={submit} className="form-stack">
      <label>Email address<input type="email" value={form.email} onChange={e=>setForm({...form,email:e.target.value})} required/></label>
      <label>Password<input type="password" value={form.password} onChange={e=>setForm({...form,password:e.target.value})} required/></label>
      {error&&<div className="error">{error}</div>}<button className="btn primary full" disabled={busy}>{busy?'Signing in…':'Sign in'}</button>
    </form><p className="auth-switch">New to SecureShare? <Link to="/register">Create an account</Link></p>
  </AuthFrame>;
}
