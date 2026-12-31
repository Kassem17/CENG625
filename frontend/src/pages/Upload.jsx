import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { UploadCloud, Search, X, ShieldCheck } from "lucide-react";
import api from "../services/api";
import { useAuth } from "../context/AuthContext";
import { unlockPrivateKeys, encryptForRecipients } from "../crypto/crypto";
import {
  getRecipientFingerprints,
  isKeyPairTrusted,
  saveTrustedKeyPair,
  formatFingerprint,
} from "../crypto/trustStore";

const MAX_FILE_BYTES = 50 * 1024 * 1024; // keep in line with MAX_FILE_SIZE_MB on the server

export default function UploadPage() {
  const { user } = useAuth();
  const [searchParams] = useSearchParams();
  const [file, setFile] = useState(null);
  const [query, setQuery] = useState("");
  const [results, setResults] = useState([]);
  const [selected, setSelected] = useState([]);
  const [fingerprints, setFingerprints] = useState({});
  const [verificationInputs, setVerificationInputs] = useState({});
  const [verified, setVerified] = useState({});
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  useEffect(() => {
    const email = searchParams.get("recipientEmail");
    if (!email) return;
    let cancelled = false;
    api
      .get("/users/search", { params: { q: email } })
      .then(async ({ data }) => {
        if (cancelled) return;
        const match = (data.users || []).find(
          (u) => String(u.email).toLowerCase() === email.toLowerCase(),
        );
        if (match) await addRecipient(match);
        else
          setError(
            "The verified contact could not be found. Search for the user again.",
          );
      })
      .catch((e) => {
        if (!cancelled)
          setError(
            e.response?.data?.message || "Could not load verified contact",
          );
      });
    return () => {
      cancelled = true;
    };
  }, [searchParams]);
  async function search() {
    setError("");
    try {
      const { data } = await api.get("/users/search", { params: { q: query } });
      setResults(data.users);
      if (!data.users.length)
        setError(
          "No user found. Type at least 2 letters of the name, or the full email.",
        );
    } catch (e) {
      setError(e.response?.data?.message || "User search failed");
    }
  }
  async function addRecipient(u) {
    if (!selected.some((x) => x._id === u._id)) {
      setSelected((current) => [...current, u]);
      try {
        const fp = await getRecipientFingerprints(u);
        setFingerprints((current) => ({ ...current, [u._id]: fp }));
        setVerified((current) => ({
          ...current,
          [u._id]: isKeyPairTrusted(u._id, fp),
        }));
      } catch (err) {
        setError(
          `Could not calculate ${u.name}'s public-key fingerprints: ${err.message}`,
        );
      }
    }
    setQuery("");
    setResults([]);
  }
  function removeRecipient(id) {
    setSelected((current) => current.filter((x) => x._id !== id));
    setVerified((current) => ({ ...current, [id]: false }));
  }
  function verifyRecipient(u) {
    const fp = fingerprints[u._id];
    const entered = verificationInputs[u._id] || {};
    if (!fp) {
      setError("Wait for the public-key fingerprints to finish calculating.");
      return;
    }
    if (saveTrustedKeyPair(u._id, fp, entered.encryption, entered.signing, u)) {
      setVerified((current) => ({ ...current, [u._id]: true }));
      setError("");
    } else {
      setVerified((current) => ({ ...current, [u._id]: false }));
      setError(
        `Fingerprint comparison failed for ${u.email}. Check both values with the recipient through a trusted, separate channel.`,
      );
    }
  }
  async function share(e) {
    e.preventDefault();
    setError("");
    setMessage("");
    if (!file || !selected.length) {
      setError("Choose a file and at least one recipient.");
      return;
    }
    if (file.size > MAX_FILE_BYTES) {
      setError("This file is larger than the 50 MB limit.");
      return;
    }
    if (
      selected.some(
        (u) =>
          !verified[u._id] ||
          !isKeyPairTrusted(u._id, fingerprints[u._id] || {}),
      )
    ) {
      setError(
        "Verify every recipient public-key fingerprint through a trusted separate channel before sharing.",
      );
      return;
    }
    setBusy(true);
    try {
      const privateKeys = await unlockPrivateKeys(
        user.encryptedPrivateKeyBackup,
        password,
      );
      const { ciphertext, metadata } = await encryptForRecipients(
        file,
        selected,
        privateKeys.signingPrivate,
        user.id,
      );
      const body = new FormData();
      body.append("ciphertext", new Blob([ciphertext]), "encrypted.bin");
      body.append("metadata", JSON.stringify(metadata));
      await api.post("/files", body, {
        headers: { "Content-Type": "multipart/form-data" },
      });
      setMessage("File encrypted, signed, and shared successfully.");
      setFile(null);
      setSelected([]);
      setPassword("");
      document.getElementById("file-picker").value = "";
    } catch (err) {
      setError(
        err.response?.data?.message || err.message || "Could not share file",
      );
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <div className="page-heading">
        <div>
          <p className="eyebrow">SECURE TRANSFER</p>
          <h1>Upload & share</h1>
          <p className="muted">
            Encrypt a file locally; verify each recipient's public-key
            fingerprints before sharing.
          </p>
        </div>
      </div>
      <form className="panel upload-panel" onSubmit={share}>
        <div className="section-title">
          <span className="step-number">1</span>
          <div>
            <h2>Select a file</h2>
            <p className="muted">The original file never gets uploaded.</p>
          </div>
        </div>
        <label className="dropzone">
          <UploadCloud size={30} />
          <strong>{file ? file.name : "Choose a file to encrypt"}</strong>
          <span>
            {file
              ? `${(file.size / 1024 / 1024).toFixed(2)} MB`
              : "Select a file from your device"}
          </span>
          <input
            id="file-picker"
            type="file"
            onChange={(e) => setFile(e.target.files?.[0] || null)}
          />
        </label>
        <div className="section-title">
          <span className="step-number">2</span>
          <div>
            <h2>Add recipients</h2>
            <p className="muted">
              Search by the recipient's name or full email.
            </p>
          </div>
        </div>
        <div className="search-box">
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                search();
              }
            }}
            placeholder="Name or email"
          />
          <button type="button" className="btn secondary" onClick={search}>
            <Search size={16} /> Search
          </button>
        </div>
        {results.length > 0 && (
          <div className="search-results">
            {results.map((u) => (
              <button type="button" key={u._id} onClick={() => addRecipient(u)}>
                <span>
                  <strong>{u.name}</strong>
                  <small>{u.email}</small>
                </span>
                <span>+ Add</span>
              </button>
            ))}
          </div>
        )}
        <div className="recipient-chips">
          {selected.map((u) => (
            <span className="chip" key={u._id}>
              {u.email}
              <button type="button" onClick={() => removeRecipient(u._id)}>
                <X size={13} />
              </button>
            </span>
          ))}
        </div>
        {selected.map((u) => {
          const fp = fingerprints[u._id];
          return (
            <div
              className="panel recipient-verification"
              key={`verify-${u._id}`}
            >
              <div className="security-row">
                <ShieldCheck />
                <div>
                  <h3>{u.name} — public-key verification</h3>
                  <p className="muted">
                    {verified[u._id]
                      ? "Fingerprint pair verified on this browser."
                      : "Not verified — sharing is blocked until you compare both fingerprints."}
                  </p>
                </div>
                <strong>{verified[u._id] ? "Verified" : "Not verified"}</strong>
              </div>
              <p className="hint">
                Compare the complete values below with fingerprints obtained
                directly from {u.name} through a trusted, separate channel (for
                example, in person or a known phone number). Do not use a value
                supplied only by this application.
              </p>
              <label>
                RSA-OAEP encryption fingerprint
                <code className="fingerprint-value">
                  {fp ? formatFingerprint(fp.encryption) : "Calculating…"}
                </code>
                <input
                  value={verificationInputs[u._id]?.encryption || ""}
                  onChange={(e) =>
                    setVerificationInputs((v) => ({
                      ...v,
                      [u._id]: { ...v[u._id], encryption: e.target.value },
                    }))
                  }
                  placeholder="Paste independently obtained fingerprint"
                />
              </label>
              <label>
                RSA-PSS signing fingerprint
                <code className="fingerprint-value">
                  {fp ? formatFingerprint(fp.signing) : "Calculating…"}
                </code>
                <input
                  value={verificationInputs[u._id]?.signing || ""}
                  onChange={(e) =>
                    setVerificationInputs((v) => ({
                      ...v,
                      [u._id]: { ...v[u._id], signing: e.target.value },
                    }))
                  }
                  placeholder="Paste independently obtained fingerprint"
                />
              </label>
              <button
                type="button"
                className="btn secondary"
                disabled={!fp}
                onClick={() => verifyRecipient(u)}
              >
                Compare and trust these keys
              </button>
            </div>
          );
        })}
        <div className="section-title">
          <span className="step-number">3</span>
          <div>
            <h2>Confirm your identity</h2>
            <p className="muted">
              Unlock your signing key locally to sign the file manifest.
            </p>
          </div>
        </div>
        <label>
          Your account password
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
            placeholder="Account password"
          />
        </label>
        <div className="crypto-note">
          <ShieldCheck size={18} />
          <span>
            AES-256-GCM encryption · RSA-OAEP key wrapping · RSA-PSS digital
            signature
          </span>
        </div>
        {error && <div className="error">{error}</div>}
        {message && <div className="success">{message}</div>}
        <button className="btn primary full" disabled={busy}>
          {busy ? "Encrypting and uploading…" : "Encrypt & share file"}
        </button>
      </form>
    </>
  );
}
