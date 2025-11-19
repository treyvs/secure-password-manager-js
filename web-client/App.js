const { useState, useEffect } = React;
const e = React.createElement;

function App() {
  const [view, setView] = useState("welcome"); // welcome, dashboard
  const [keychain, setKeychain] = useState(null);
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");
  
  // For dashboard
  const [domain, setDomain] = useState("");
  const [sitePassword, setSitePassword] = useState("");
  const [searchResult, setSearchResult] = useState(null);

  // --- ACTIONS ---

  const handleInit = async () => {
    if (!password) return setError("Enter a master password");
    try {
      setStatus("Initializing...");
      const k = await window.Keychain.init(password);
      setKeychain(k);
      setView("dashboard");
      setStatus("");
      setError("");
    } catch (e) {
      setError("Init failed: " + e);
    }
  };

  const handleLoad = async (fileData, trustedHash) => {
    if (!password) return setError("Enter a master password first");
    try {
      setStatus("Decrypting database...");
      const k = await window.Keychain.load(password, fileData, trustedHash);
      setKeychain(k);
      setView("dashboard");
      setStatus("Loaded successfully!");
      setError("");
    } catch (e) {
      setError(e.toString());
      setStatus("");
    }
  };

  const handleFileUpload = (e) => {
    const file = e.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = (evt) => {
      // We assume the file contains just the JSON dump
      // For trusted hash, we'll ask the user or check if it's empty
      const json = evt.target.result;
      const hash = prompt("Enter trusted SHA-256 hash (optional):");
      handleLoad(json, hash);
    };
    reader.readAsText(file);
  };

  const handleAdd = async () => {
    if (!domain || !sitePassword) return setError("Domain and password required");
    try {
      await keychain.set(domain, sitePassword);
      setDomain("");
      setSitePassword("");
      setStatus(`Password for ${domain} saved.`);
    } catch (e) {
      setError("Save failed: " + e);
    }
  };

  const handleGet = async () => {
    if (!domain) return setError("Enter domain to search");
    try {
      const pass = await keychain.get(domain);
      if (pass) {
        setSearchResult({ domain, pass });
        setStatus("Found!");
      } else {
        setSearchResult(null);
        setError("No password found for that domain.");
      }
    } catch (e) {
      setError("Get failed: " + e);
    }
  };

  const handleRemove = async () => {
     if (!domain) return setError("Enter domain to remove");
     try {
        const removed = await keychain.remove(domain);
        if(removed) setStatus("Removed " + domain);
        else setError("Domain not found");
     } catch(e) {
        setError("Remove failed: " + e);
     }
  };

  const handleDump = async () => {
    try {
      const [json, hash] = await keychain.dump();
      // Download file
      const blob = new Blob([json], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = "password_db.json";
      a.click();
      
      // Show hash
      alert(`Database saved!\n\nINTEGRITY HASH (Save this safely!):\n${hash}`);
    } catch (e) {
      setError("Dump failed: " + e);
    }
  };

  // --- VIEWS ---

  if (view === "welcome") {
    return e('div', {className: "bg-gray-800 p-8 rounded-xl shadow-2xl border border-gray-700 text-center"}, [
        e('h1', {key: 'title', className: "text-3xl font-bold mb-6 text-blue-400"}, "Secure Password Manager"),
        e('input', {
            key: 'passwordInput',
            type: "password", 
            placeholder: "Master Password", 
            className: "w-full p-3 mb-4 rounded bg-gray-700 border border-gray-600 focus:border-blue-500 outline-none text-white",
            value: password,
            onChange: (e) => setPassword(e.target.value)
        }),
        e('div', {key: 'actions', className: "flex gap-4 justify-center"}, [
            e('button', {
                key: 'initBtn',
                onClick: handleInit,
                className: "bg-blue-600 hover:bg-blue-700 text-white font-bold py-2 px-6 rounded transition"
            }, "New Keychain"),
            e('div', {key: 'loadWrapper', className: "relative overflow-hidden inline-block"}, [
                e('button', {
                    key: 'loadBtn',
                    className: "bg-green-600 hover:bg-green-700 text-white font-bold py-2 px-6 rounded transition"
                }, "Load from File"),
                e('input', {
                    key: 'fileInput',
                    type: "file", 
                    onChange: handleFileUpload,
                    className: "absolute left-0 top-0 opacity-0 w-full h-full cursor-pointer"
                })
            ])
        ]),
        error && e('p', {key: 'error', className: "text-red-400 mt-4"}, error),
        status && e('p', {key: 'status', className: "text-blue-300 mt-4 animate-pulse"}, status)
    ]);
  }

  return e('div', {className: "bg-gray-800 p-8 rounded-xl shadow-2xl border border-gray-700 w-full max-w-2xl mx-auto"}, [
      e('div', {key: 'header', className: "flex justify-between items-center mb-6 border-b border-gray-700 pb-4"}, [
        e('h2', {key: 'vaultTitle', className: "text-2xl font-bold text-white"}, "My Vault"),
        e('button', {
            key: 'dumpBtn',
            onClick: handleDump, 
            className: "bg-purple-600 hover:bg-purple-700 px-4 py-2 rounded text-sm font-bold text-white"
        }, "Save & Export")
      ]),

      e('div', {key: 'addSection', className: "mb-8 bg-gray-700 p-4 rounded-lg"}, [
        e('h3', {key: 'addTitle', className: "text-lg font-semibold mb-3 text-gray-300"}, "Add / Update Password"),
        e('div', {key: 'inputs', className: "flex gap-2 mb-2"}, [
          e('input', {
            key: 'domainInput',
            className: "flex-1 p-2 rounded bg-gray-600 border border-gray-500 focus:border-blue-400 outline-none text-white",
            placeholder: "Domain (e.g., google.com)",
            value: domain,
            onChange: (e) => setDomain(e.target.value)
          }),
          e('input', {
            key: 'passInput',
            type: "text",
            className: "flex-1 p-2 rounded bg-gray-600 border border-gray-500 focus:border-blue-400 outline-none text-white",
            placeholder: "Password",
            value: sitePassword,
            onChange: (e) => setSitePassword(e.target.value)
          })
        ]),
        e('div', {key: 'buttons', className: "flex gap-2"}, [
            e('button', {
                key: 'saveBtn',
                onClick: handleAdd, 
                className: "bg-blue-500 hover:bg-blue-600 px-4 py-2 rounded flex-1 font-bold text-white"
            }, "Save Password"),
            e('button', {
                key: 'retrieveBtn',
                onClick: handleGet, 
                className: "bg-gray-500 hover:bg-gray-600 px-4 py-2 rounded flex-1 font-bold text-white"
            }, "Retrieve"),
             e('button', {
                key: 'removeBtn',
                onClick: handleRemove, 
                className: "bg-red-500 hover:bg-red-600 px-4 py-2 rounded flex-1 font-bold text-white"
            }, "Remove")
        ])
      ]),

      searchResult && e('div', {key: 'result', className: "mb-6 bg-green-900/30 border border-green-500/50 p-4 rounded text-center"}, [
          e('p', {key: 'resTitle', className: "text-gray-300 text-sm uppercase tracking-wide"}, `Password for ${searchResult.domain}`),
          e('p', {key: 'resPass', className: "text-2xl font-mono text-green-400 mt-2 bg-black/20 p-2 rounded inline-block"}, searchResult.pass)
      ]),

      e('div', {key: 'statusBar', className: "mt-4 text-center h-6"}, [
        error ? e('span', {key: 'errText', className: "text-red-400 font-medium"}, error) : 
        e('span', {key: 'statusText', className: "text-green-400 font-medium"}, status)
      ]),
      
      e('div', {key: 'logout', className: "mt-8 text-center"}, [
         e('button', {
             onClick: () => window.location.reload(), 
             className: "text-gray-500 hover:text-white text-sm underline"
         }, "Lock Keychain (Logout)")
      ])
  ]);
}

// Render
const root = ReactDOM.createRoot(document.getElementById('root'));
root.render(e(App));