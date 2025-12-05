const $ = (s) => document.querySelector(s);
const $$ = (s) => Array.from(document.querySelectorAll(s));

// Tabs
const tabs = $$(".tab-btn");
const panels = $$(".tab-panel");
tabs.forEach(btn => {
  btn.addEventListener("click", () => {
    tabs.forEach(b => b.classList.remove("active"));
    panels.forEach(p => p.classList.remove("active"));
    btn.classList.add("active");
    $("#" + btn.dataset.tab).classList.add("active");
  });
});

$("#yr").textContent = new Date().getFullYear();

// ---------- Password strength (simple heuristic)
const strength = (pw) => {
  let s = 0;
  if (pw.length >= 8) s++;
  if (pw.length >= 12) s++;
  if (/[A-Z]/.test(pw)) s++;
  if (/[a-z]/.test(pw)) s++;
  if (/\d/.test(pw)) s++;
  if (/[^A-Za-z0-9]/.test(pw)) s++;
  return s;
};
$("#password").addEventListener("input", e => {
  const s = strength(e.target.value);
  const labels = ["Very weak", "Weak", "OK", "Good", "Strong", "Very strong", "Excellent"];
  $("#pwStrength").textContent = "Strength: " + labels[s];
});

// ---------- Capacity check
const capacityDiv = $("#capacity");
$("#embedImage").addEventListener("change", async (e) => {
  capacityDiv.textContent = "Capacity: —";
  const file = e.target.files?.[0];
  if (!file) return;
  const fd = new FormData();
  fd.append("image", file);
  try {
    const res = await fetch("/capacity", { method: "POST", body: fd });
    const data = await res.json();
    if (data.error) throw new Error(data.error);
    capacityDiv.textContent = `Capacity: ~${data.bytes.toLocaleString()} bytes (${data.width}×${data.height})`;
  } catch (err) {
    capacityDiv.textContent = "Capacity: (error)";
  }
});

// ---------- Embed
$("#embedForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("#embedError").textContent = "";

  const img = $("#embedImage").files?.[0];
  const pw = $("#password").value.trim();
  if (!img || !pw) {
    $("#embedError").textContent = "Image and password are required.";
    return;
  }

  const fd = new FormData(e.target);
  try {
    const res = await fetch("/embed", { method: "POST", body: fd });
    if (res.headers.get("content-type")?.includes("application/json")) {
      const err = await res.json();
      throw new Error(err.error || "Embed failed");
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "stego.png";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  } catch (err) {
    $("#embedError").textContent = err.message;
  }
});

// ---------- Extract (JSON response shown in-page)
$("#extractForm").addEventListener("submit", async (e) => {
  e.preventDefault(); // IMPORTANT: prevent browser navigation
  $("#extractError").textContent = "";
  $("#extractResult").classList.add("hidden");
  $("#fileArea").classList.add("hidden");
  $("#copyBtn").classList.add("hidden");

  const img = $("#extractImage").files?.[0];
  const pw = $("#extractPassword").value.trim();
  if (!img || !pw) {
    $("#extractError").textContent = "Image and password are required.";
    return;
  }

  const fd = new FormData();
  fd.append("image", img);
  fd.append("password", pw);

  try {
    const res = await fetch("/extract", { method: "POST", body: fd });
    const data = await res.json();
    if (data.error) throw new Error(data.error);

    $("#extractResult").classList.remove("hidden");
    $("#copyBtn").classList.remove("hidden");

    if (data.mode === "bundle") {
      $("#extractedText").textContent = data.message || "";
      if (data.file && data.file.b64) {
        $("#fileArea").classList.remove("hidden");
        $("#fileName").textContent = data.file.name || "(unnamed)";
        const bytes = atob(data.file.b64);
        const arr = new Uint8Array(bytes.length);
        for (let i = 0; i < bytes.length; i++) arr[i] = bytes.charCodeAt(i);
        const blob = new Blob([arr], { type: data.file.mime || "application/octet-stream" });
        const url = URL.createObjectURL(blob);
        const a = $("#fileDownload");
        a.href = url;
        a.download = data.file.name || "hidden.bin";
      }
    } else {
      $("#extractedText").textContent = data.message || "";
    }
  } catch (err) {
    $("#extractError").textContent = err.message;
  }
});

// Copy button
$("#copyBtn").addEventListener("click", async () => {
  const txt = $("#extractedText").textContent || "";
  try {
    await navigator.clipboard.writeText(txt);
    const old = $("#copyBtn").textContent;
    $("#copyBtn").textContent = "Copied!";
    setTimeout(() => $("#copyBtn").textContent = old, 1200);
  } catch { /* ignore */ }
});
