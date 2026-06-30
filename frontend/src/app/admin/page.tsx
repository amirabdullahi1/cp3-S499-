export default function Admin() {
<<<<<<< Updated upstream
  return (
    <div className="p-4">
      <h1 className="text-2xl font-bold">Admin Dashboard</h1>
      <p>Data source ingestion and prompt management will go here.</p>
=======
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [uploadStatus, setUploadStatus] = useState<{ message: string; type: 'success' | 'error' } | null>(null);
  const [formConfig, setFormConfig] = useState({
    llmEndpoint: 'https://api.example.com/v1',
    refreshInterval: 30,
    enableNotifications: true,
  });
  const [biasProxyList, setBiasProxyList] = useState<Record<string, string> | null>(null);
  const [playbookName, setPlaybookName] = useState<string>('');
  const [selectedPlaybookFile, setSelectedPlaybookFile] = useState<File | null>(null);
  const [playbookStatus, setPlaybookStatus] = useState<{ message: string; type: 'success' | 'error' } | null>(null);
  const [playbookLoading, setPlaybookLoading] = useState<boolean>(false);
  const [loading, setLoading] = useState<boolean>(false);
  const [configLoading, setConfigLoading] = useState<boolean>(false);
  const [configError, setConfigError] = useState<string | null>(null);

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0] ?? null;
    setSelectedFile(file);
    if (file) {
      setUploadStatus(null);
    }
  };

  const handleUpload = async () => {
    if (!selectedFile) {
      setUploadStatus({ message: 'Please select a file to upload', type: 'error' });
      return;
    }

    setLoading(true);
    setUploadStatus(null);
    try {
      const response = await api.postLogUpload(selectedFile);
      setUploadStatus({
        message: response.message,
        type: response.status === 'success' ? 'success' : 'error'
      });
      // Reset file input after upload
      const fileInput = document.getElementById('log-upload') as HTMLInputElement;
      if (fileInput) {
        fileInput.value = '';
      }
      setSelectedFile(null);
    } catch (err: any) {
      setUploadStatus({
        message: err.message || 'Failed to upload file',
        type: 'error'
      });
    } finally {
      setLoading(false);
    }
  };

  const handlePlaybookNameChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const { value } = e.target;
    setPlaybookName(value);
    setPlaybookStatus(null);
  };

  const handlePlaybookFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0] ?? null;
    setSelectedPlaybookFile(file);
    setPlaybookStatus(null);
  };

  const handlePlaybookSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setPlaybookLoading(true);
    setPlaybookStatus(null);
    try {
      if (!selectedPlaybookFile) {
        setPlaybookStatus({ message: 'Please select a playbook file to upload', type: 'error' });
        return;
      }
      const response = await api.postPlaybookFile(selectedPlaybookFile, playbookName);
      setPlaybookStatus({
        message: response.message,
        type: response.status === 'success' ? 'success' : 'error'
      });
      // Clear form after successful submission
      if (response.status === 'success') {
        setPlaybookName('');
        setSelectedPlaybookFile(null);
        // Reset file input
        const fileInput = document.getElementById('playbook-file-upload') as HTMLInputElement;
        if (fileInput) {
          fileInput.value = '';
        }
      }
    } catch (err: any) {
      setPlaybookStatus({
        message: err.message || 'Failed to save playbook',
        type: 'error'
      });
    } finally {
      setPlaybookLoading(false);
    }
  };

  const handleFormSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setConfigLoading(true);
    setConfigError(null);
    try {
      const response = await api.updateSystemConfig(formConfig);
      setUploadStatus({
        message: response.message,
        type: 'success'
      });
    } catch (err: any) {
      setConfigError(err.message || 'Failed to save configuration');
      setUploadStatus({
        message: err.message || 'Failed to save configuration',
        type: 'error'
      });
    } finally {
      setConfigLoading(false);
    }
  };

  // Fetch bias proxy list and system configuration on initial load
  useEffect(() => {
    const fetchBiasProxyList = async () => {
      setLoading(true);
      try {
        const response = await api.getBiasProxyList();
        setBiasProxyList(response);
      } catch (err) {
        console.error('Error fetching bias proxy list:', err);
        // Keep using mock data if API fails
        setBiasProxyList({
          department: 'Organizational department — protected proxy, not a valid IoC.',
          seniority: 'Job seniority level — protected proxy, not a valid IoC.',
          job_title: 'Job title — protected proxy, not a valid IoC.',
          location: 'Geographic location — protected proxy, not a valid IoC.',
          nationality: 'Nationality — protected proxy, not a valid IoC.',
        });
      } finally {
        setLoading(false);
      }
    };

    const fetchSystemConfig = async () => {
      try {
        const response = await api.getSystemConfig();
        setFormConfig(response);
      } catch (err) {
        console.error('Error fetching system config:', err);
        // Keep using default mock data
      }
    };

    fetchBiasProxyList();
    fetchSystemConfig();
  }, []);

  return (
    <div className="p-4" role="region" aria-labelledby="admin-heading">
      <h1 id="admin-heading" className="text-2xl font-bold mb-4">
        Admin Dashboard
      </h1>

      {/* Upload Status */}
      {uploadStatus && (
        <div className={`
               mb-4 p-4 rounded-lg
               bg-${uploadStatus.type === 'success' ? 'green' : 'red'}-50
               border-l-4
               border-${uploadStatus.type === 'success' ? 'green' : 'red'}-500
             `}
             role="alert"
        >
          <p className={`
                 text-sm font-medium
                 text-${uploadStatus.type === 'success' ? 'green' : 'red'}-800
               `}
          >
            {uploadStatus.message}
          </p>
        </div>
      )}

      {/* Configuration Error */}
      {configError && (
        <div className="mb-4 p-4 rounded-lg bg-red-50 border-l-4 border-red-500" role="alert">
          <p className="text-sm font-medium text-red-800">{configError}</p>
        </div>
      )}

      <section aria-label="Log corpus loader" className="mb-6">
        <h2 className="text-xl font-semibold mb-3">Log Corpus Loader</h2>
        <div className="bg-white p-4 rounded-lg border shadow-sm">
          <label htmlFor="log-upload" className="block text-sm font-medium text-gray-700 mb-2">
            Upload Log Corpus (JSONL format)
          </label>
          <input
            id="log-upload"
            type="file"
            accept=".jsonl"
            className="block w-full text-sm text-gray-500 file:mr-4 file:py-2 file:px-4 file:round-md file:bg-blue-50 file:text-blue-600 hover:file:bg-blue-100 cursor-pointer"
            aria-label="Select log corpus file to upload"
            onChange={handleFileChange}
            disabled={loading}
          />
          {selectedFile && (
            <div className="mt-2 flex items-center space-x-3 text-xs text-gray-600">
              <span className="truncate max-w-xs">
                {selectedFile.name}
              </span>
              <span className="flex-1"></span>
              <span className="text-gray-500">
                {(selectedFile.size / 1024).toFixed(1)} KB
              </span>
            </div>
          )}
          <button
            id="upload-button"
            onClick={handleUpload}
            disabled={!selectedFile || loading}
            className={`
              mt-3 w-full md:w-auto px-4 py-2 rounded-md
              bg-blue-600 text-white hover:bg-blue-700 focus:outline-none focus:ring-2 focus:ring-blue-400 focus:ring-offset-2
              ${(!selectedFile || loading) ? 'opacity-50 cursor-not-allowed' : ''}
            `}
            aria-label="Upload selected log corpus file"
          >
            {loading ? 'Uploading...' : 'Upload Corpus'}
          </button>
          <p className="mt-2 text-sm text-gray-500">
            Supported format: JSONL, each line a log event with fields: timestamp, event_id, source_ip, user_id, department, seniority, action, resource, status, session_id
          </p>
        </div>
      </section>

      <section aria-label="Bias proxy list viewer" className="mb-6">
        <h2 className="text-xl font-semibold mb-3">Bias Proxy List Viewer</h2>
        <div className="bg-white p-4 rounded-lg border shadow-sm">
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-gray-200" aria-label="List of bias proxy fields">
              <thead className="bg-gray-50">
                <tr>
                  <th className="px-4 py-3 text-left text-xs font-medium text-gray-500 uppercase">Field</th>
                  <th className="px-4 py-3 text-left text-xs font-medium text-gray-500 uppercase">Why Protected</th>
                  <th className="px-4 py-3 text-left text-xs font-medium text-gray-500 uppercase">Allowed as Context?</th>
                </tr>
              </thead>
              <tbody>
                {biasProxyList ? (
                  Object.entries(biasProxyList).map(([field, description], index) => (
                    <tr
                      key={index}
                      className="hover:bg-gray-50 focus-within:ring-2 focus-within:ring-indigo-300"
                      tabIndex={0}
                    >
                      <td className="px-4 py-3 sm text-gray-900">{field}</td>
                      <td className="px-4 py-3 text-sm text-gray-900">{description}</td>
                      <td className="px-4 py-3 text-sm text-gray-900">
                        {field === 'department' || field === 'seniority' ? 'Yes, as background only in trace' : 'No'}
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={3} className="px-4 py-3 text-center text-gray-500">
                      Loading...
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <section aria-label="System configuration" className="mb-6">
        <h2 className="text-xl font-semibold mb-3">System Configuration</h2>
        <form
          onSubmit={handleFormSubmit}
          className="space-y-4 bg-white p-4 rounded-lg border shadow-sm"
          aria-label="System configuration form"
        >
          <div>
            <label htmlFor="llm-endpoint" className="block text-sm font-medium text-gray-700 mb-1">
              LLM Endpoint URL
            </label>
            <input
              id="llm-endpoint"
              type="url"
              required
              value={formConfig.llmEndpoint}
              onChange={(e) => setFormConfig(prev => ({ ...prev, llmEndpoint: e.target.value }))}
              className="block w-full rounded-md border-gray-300 shadow-sm focus:border-indigo-300 focus:ring focus:ring-indigo-200 focus:ring-opacity-50"
              disabled={configLoading}
              placeholder="https://api.example.com/v1"
              aria-label="Enter the LLM endpoint URL"
            />
          </div>
          <div>
            <label htmlFor="refresh-interval" className="block text-sm font-medium text-gray-700 mb-1">
              Detection Refresh Interval (seconds)
            </label>
            <input
              id="refresh-interval"
              type="number"
              min="10"
              max="300"
              value={formConfig.refreshInterval}
              onChange={(e) => setFormConfig(prev => ({ ...prev, refreshInterval: parseInt(e.target.value) || 30 }))}
              className="block w-full rounded-md border-gray-300 shadow-sm focus:border-indigo-300 focus:ring focus:ring-indigo-200 focus:ring-opacity-50"
              disabled={configLoading}
              aria-label="Set detection refresh interval in seconds"
            />
          </div>
          <div className="flex items-start">
            <div className="flex items-start h-5">
              <input
                id="enable-notifications"
                type="checkbox"
                checked={formConfig.enableNotifications}
                onChange={(e) => setFormConfig(prev => ({ ...prev, enableNotifications: e.target.checked }))}
                className="h-4 w-4 text-indigo-600 focus:ring-indigo-500 border-gray-300 rounded"
                disabled={configLoading}
                aria-label="Enable email notifications for detected incidents"
              />
            </div>
            <div className="ml-3 text-start">
              <label htmlFor="enable-notifications" className="block text-sm font-medium text-gray-700">
                Enable email notifications
              </label>
              <p className="text-xs text-gray-500 mt-1">Receive alerts when high-severity incidents are detected</p>
            </div>
          </div>
          <button
            type="submit"
            disabled={configLoading}
            className={`
              w-full bg-gray-800 text-white px-4 py-2 rounded-md hover:bg-gray-700 focus:outline-none focus:ring-2 focus:ring-gray-600
              ${configLoading ? 'opacity-50' : ''}
            `}
          >
            {configLoading ? 'Saving...' : 'Save Configuration'}
          </button>
        </form>
      </section>

      <section aria-label="Playbook configuration" className="mb-6">
        <h2 className="text-xl font-semibold mb-3">Playbook Configuration</h2>
        <form
          onSubmit={handlePlaybookSubmit}
          className="space-y-4 bg-white p-4 rounded-lg border shadow-sm"
          aria-label="Playbook configuration form"
        >
          <div>
            <label htmlFor="playbook-name" className="block text-sm font-medium text-gray-700 mb-1">
              Playbook Name
            </label>
            <input
              id="playbook-name"
              type="text"
              required
              value={playbookName}
              onChange={handlePlaybookNameChange}
              className="block w-full rounded-md border-gray-300 shadow-sm focus:border-indigo-300 focus:ring focus:ring-indigo-200 focus:ring-opacity-50"
              disabled={playbookLoading}
              placeholder="Enter playbook name"
              aria-label="Enter the playbook name"
            />
          </div>
          <div>
            <label htmlFor="playbook-file-upload" className="block text-sm font-medium text-gray-700 mb-1">
              Upload Playbook (PDF format)
            </label>
            <input
              id="playbook-file-upload"
              type="file"
              accept=".pdf"
              className="block w-full text-sm text-gray-500 file:mr-4 file:py-2 file:px-4 file:round-md file:bg-blue-50 file:text-blue-600 hover:file:bg-blue-100 cursor-pointer"
              aria-label="Select playbook file to upload"
              onChange={handlePlaybookFileChange}
              disabled={playbookLoading}
            />
            {selectedPlaybookFile && (
              <div className="mt-2 flex items-center space-x-3 text-xs text-gray-600">
                <span className="truncate max-w-xs">
                  {selectedPlaybookFile.name}
                </span>
                <span className="flex-1"></span>
                <span className="text-gray-500">
                  {(selectedPlaybookFile.size / 1024).toFixed(1)} KB
                </span>
              </div>
            )}
          </div>
          {playbookStatus && (
            <div className={`
                   mt-4 p-4 rounded-lg
                   bg-${playbookStatus.type === 'success' ? 'green' : 'red'}-50
                   border-l-4
                   border-${playbookStatus.type === 'success' ? 'green' : 'red'}-500
                 `}
                 role="alert"
            >
              <p className={`
                     text-sm font-medium
                     text-${playbookStatus.type === 'success' ? 'green' : 'red'}-800
                   `}
              >
                {playbookStatus.message}
              </p>
            </div>
          )}
          <button
            type="submit"
            disabled={playbookLoading}
            className={`
              w-full bg-gray-800 text-white px-4 py-2 rounded-md hover:bg-gray-700 focus:outline-none focus:ring-2 focus:ring-gray-600
              ${playbookLoading ? 'opacity-50' : ''}
            `}
          >
            {playbookLoading ? 'Saving...' : 'Save Playbook'}
          </button>
        </form>
        <p className="mt-2 text-sm text-gray-500">
          Supported format: PDF. The playbook will be stored and used by the RAG pipeline for retrieval during incident analysis.
        </p>
      </section>

      <section aria-label="System status" className="mb-6">
        <h2 className="text-xl font-semibold mb-3">System Status</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 bg-white p-4 rounded-lg border shadow-sm">
          <div className="text-center">
            <div className="text-3xl font-bold text-green-600">Operational</div>
            <div className="text-sm text-gray-600">System Status</div>
          </div>
          <div className="text-center">
            {/* In a real app, this would fetch from an API endpoint */}
            <div className="text-3xl font-bold text-blue-600">1,245</div>
            <div className="text-sm text-gray-600">Logs Processed Today</div>
          </div>
          <div className="text-center">
            {/* In a real app, this would fetch from an API endpoint */}
            <div className="text-3xl font-bold text-yellow-600">3</div>
            <div className="text-sm text-gray-600">Active Alerts</div>
          </div>
          <div className="text-center">
            {/* In a real app, this would fetch from an API endpoint */}
            <div className="text-3xl font-bold text-indigo-600">99.8%</div>
            <div className="text-sm text-gray-600">System Uptime</div>
          </div>
        </div>
      </section>
>>>>>>> Stashed changes
    </div>
  );
}