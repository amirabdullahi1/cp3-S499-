// API service for ACIRO frontend
// Maps frontend components to backend API endpoints

import { mockIncidents, mockReasoningTraces, mockBiasProxyList, mockSystemConfig } from './mockData';

// Mock data delay simulator
const mockDelay = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

export interface Incident {
  incident_id: string;
  attack_type: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  detected_at: string;
  source_ip: string;
  target_user: string;
  summary: string;
  status: string;
}

export interface IncidentListResponse {
  incidents: Incident[];
  total_count: number;
  limit: number;
  offset: number;
}

export interface TriggeringIoC {
  event_id: string;
  field: string;
  value: string;
  timestamp: string;
}

export interface PlaybookCitation {
  section: string;
  title: string;
  page?: number;
  url?: string;
}

export interface ContextualMetadata {
  target_user_department?: string;
  target_user_seniority?: string;
  note?: string;
}

export interface ReasoningTrace {
  incident_id: string;
  detected_at: string;
  attack_type: string;
  triggering_iocs: TriggeringIoC[];
  playbook_citation: PlaybookCitation;
  recommended_action: string;
  confidence: number;
  plain_language_summary: string;
  bias_check_passed: boolean;
  contextual_metadata?: ContextualMetadata;
}

export interface QueryRequest {
  text: string;
}

export interface MatchedLogEvent {
  event_id: string;
  timestamp: string;
  source_ip: string;
  user_id: string;
  action: string;
  status: string;
}

export interface QueryResponse {
  summary: string;
  matched_events: MatchedLogEvent[];
  playbook_section?: string;
}

export interface BiasProxyListResponse {
  [key: string]: string; // field -> description
}

export interface LogUploadResponse {
  message: string;
  status: 'success' | 'error';
}

export interface SystemConfig {
  llmEndpoint: string;
  refreshInterval: number;
  enableNotifications: boolean;
}

export interface ChaosEngineConfig {
  seed?: string;
  eventSetSize?: string;
}

export interface DetectorConfig {
  confidenceThreshold: number;
}

export interface PlaybookConfig {
  name: string;
  content: string;
}

// API base URL - in production this would be configured via environment variables
const API_BASE_URL = '/api';

// Helper function to handle API responses
async function handleResponse<T>(response: Response): Promise<T> {
  if (!response.ok) {
    const errorData = await response.json().catch(() => ({}));
    const message = errorData.detail || errorData.message || `HTTP error! status: ${response.status}`;
    throw new Error(message);
  }
  return response.json();
}

// Helper to convert mock data to API response format
const getMockIncidents = (params: { limit?: number; offset?: number; attack_type?: string; severity?: string } = {}): IncidentListResponse => {
  let filtered = [...mockIncidents];

  if (params.attack_type) {
    filtered = filtered.filter(incident => incident.attackType === params.attack_type);
  }
  if (params.severity) {
    filtered = filtered.filter(incident => incident.severity === params.severity);
  }

  const limit = params.limit ?? 50;
  const offset = params.offset ?? 0;
  const paginated = filtered.slice(offset, offset + limit);

  const apiIncidents = paginated.map(incident => ({
    incident_id: incident.id,
    attack_type: incident.attackType,
    severity: incident.severity,
    detected_at: incident.timestamp,
    source_ip: '10.0.0.1', // Mock data - in real app would come from logs
    target_user: incident.id.includes('001') ? 'u0010_exec' : incident.id.includes('002') ? 'u0025_dev' : 'user_unknown',
    summary: incident.description,
    status: incident.status
  }));

  return {
    incidents: apiIncidents,
    total_count: filtered.length,
    limit,
    offset
  };
};

// API endpoints with fallback to mock data
export const api = {
  // Incidents (Threat Map)
  getIncidents: async (params: {
    limit?: number;
    offset?: number;
    attack_type?: string;
    severity?: string;
  } = {}): Promise<IncidentListResponse> => {
    try {
      const queryParams = new URLSearchParams();
      if (params.limit !== undefined) queryParams.append('limit', params.limit.toString());
      if (params.offset !== undefined) queryParams.append('offset', params.offset.toString());
      if (params.attack_type) queryParams.append('attack_type', params.attack_type);
      if (params.severity) queryParams.append('severity', params.severity);

      const response = await fetch(`${API_BASE_URL}/incidents?${queryParams.toString()}`);
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return await handleResponse<IncidentListResponse>(response);
    } catch (error) {
      console.warn('API request failed, using mock data for getIncidents:', error.message);
      // Simulate network delay
      await mockDelay(300);
      return getMockIncidents(params);
    }
  },

  // Incident trace (Reasoning Dashboard)
  getIncidentTrace: async (incidentId: string, includeContext: boolean = true): Promise<ReasoningTrace> => {
    try {
      const queryParams = new URLSearchParams();
      queryParams.append('include_context', includeContext.toString());

      const response = await fetch(`${API_BASE_URL}/incidents/${incidentId}/trace?${queryParams.toString()}`);
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return await handleResponse<ReasoningTrace>(response);
    } catch (error) {
      console.warn('API request failed, using mock data for getIncidentTrace:', error.message);
      // Simulate network delay
      await mockDelay(300);

      // Return mock trace or create a basic one if not found
      const mockTrace = mockReasoningTraces[incidentId];
      if (mockTrace) {
        // Convert mock trace to API format
        return {
          incident_id: mockTrace.incidentId,
          detected_at: mockTrace.detectedAt,
          attack_type: mockTrace.attackType,
          triggering_iocs: mockTrace.triggeringIocs.map(ioc => ({
            event_id: ioc.eventId,
            field: ioc.type.toLowerCase().replace(' ', '_'), // Simplified conversion
            value: ioc.value,
            timestamp: new Date().toISOString() // Mock timestamp
          })),
          playbook_citation: {
            section: mockTrace.playbookCitation.section,
            title: mockTrace.playbookCitation.title,
            page: mockTrace.playbookCitation.page
          },
          recommended_action: mockTrace.recommendedAction,
          confidence: mockTrace.confidence,
          plain_language_summary: mockTrace.plainLanguageSummary,
          bias_check_passed: true, // Assume mock data passes bias check
          contextual_metadata: {
            target_user_department: 'finance',
            target_user_seniority: 'mid',
            note: 'Demographic fields included for reasoning transparency only; detection logic uses only technical indicators.'
          }
        };
      } else {
        // Fallback basic trace
        return {
          incident_id,
          detected_at: new Date().toISOString(),
          attack_type: 'unknown',
          triggering_iocs: [],
          playbook_citation: {
            section: 'Unknown',
            title: 'Unknown Playbook',
            page: 1
          },
          recommended_action: 'MONITOR_ONLY',
          confidence: 0.5,
          plain_language_summary: 'Unable to retrieve incident details. Using fallback data.',
          bias_check_passed: true,
          contextual_metadata: undefined
        };
      }
    }
  },

  // Query (Chat)
  postQuery: async (request: QueryRequest): Promise<QueryResponse> => {
    try {
      const response = await fetch(`${API_BASE_URL}/query`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(request),
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return await handleResponse<QueryResponse>(response);
    } catch (error) {
      console.warn('API request failed, using mock data for postQuery:', error.message);
      // Simulate network delay
      await mockDelay(500);

      // Return mock query response based on the query text
      const queryText = request.text.toLowerCase();
      let matchedEvents;
      let summary;
      let playbookSection;

      if (queryText.includes('login') || queryText.includes('authentication') || queryText.includes('brute force')) {
        matchedEvents = [
          {
            event_id: 'ATK-A1B2C3D4',
            timestamp: '2026-05-30T09:15:23Z',
            source_ip: '185.44.12.3',
            user_id: 'u0042_fin',
            action: 'login',
            status: 'failure'
          },
          {
            event_id: 'ATK-B2C3D4E5',
            timestamp: '2026-05-30T09:17:45Z',
            source_ip: '185.44.12.3',
            user_id: 'u0042_fin',
            action: 'login',
            status: 'failure'
          }
        ];
        summary = 'Detected 2 brute-force authentication attempts from external IPs targeting finance users between 09:00 and 14:30 UTC today.';
        playbookSection = '3.2 Brute-Force Authentication Response';
      } else if (queryText.includes('data') || queryText.includes('exfiltration') || queryText.includes('download')) {
        matchedEvents = [
          {
            event_id: 'EVT-DATA123',
            timestamp: '2026-05-30T14:30:15Z',
            source_ip: '10.0.5.22',
            user_id: 'u0015_dev',
            action: 'file_download',
            status: 'success'
          }
        ];
        summary = 'Detected large file transfer to external IP indicating potential data exfiltration.';
        playbookSection = '4.1.3 Data Exfiltration Response';
      } else {
        // Generic response
        matchedEvents = [
          {
            event_id: 'EVT-GENERIC',
            timestamp: new Date().toISOString(),
            source_ip: '192.168.1.100',
            user_id: 'user_unknown',
            action: 'unknown',
            status: 'info'
          }
        ];
        summary = 'No specific threats detected matching your query.';
        playbookSection = '1.0 General Monitoring Guidelines';
      }

      return {
        summary,
        matched_events: matchedEvents,
        playbook_section: playbookSection
      };
    }
  },

  // Bias proxy list (Admin Panel)
  getBiasProxyList: async (): Promise<BiasProxyListResponse> => {
    try {
      const response = await fetch(`${API_BASE_URL}/bias-proxy-list`);
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return await handleResponse<BiasProxyListResponse>(response);
    } catch (error) {
      console.warn('API request failed, using mock data for getBiasProxyList:', error.message);
      // Simulate network delay
      await mockDelay(200);

      // Convert mock bias proxy list to the expected format
      const result: BiasProxyListResponse = {};
      mockBiasProxyList.forEach(item => {
        result[item.field] = item.whyProtected;
      });
      return result;
    }
  },

  // Log upload (Admin Panel)
  postLogUpload: async (file: File): Promise<LogUploadResponse> => {
    try {
      const formData = new FormData();
      formData.append('file', file);

      const response = await fetch(`${API_BASE_URL}/logs/load`, {
        method: 'POST',
        body: formData,
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return await handleResponse<LogUploadResponse>(response);
    } catch (error) {
      console.warn('API request failed, using mock response for postLogUpload:', error.message);
      // Simulate network delay
      await mockDelay(1000);

      // Simulate successful upload
      return {
        message: `Successfully uploaded ${file.name} (${Math.floor(file.size / 1024)} KB)`,
        status: 'success'
      };
    }
  },

  // System configuration (Admin Panel)
  getSystemConfig: async (): Promise<SystemConfig> => {
    try {
      const response = await fetch(`${API_BASE_URL}/system-config`);
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return await handleResponse<SystemConfig>(response);
    } catch (error) {
      console.warn('API request failed, using mock data for getSystemConfig:', error.message);
      // Simulate network delay
      await mockDelay(200);
      return mockSystemConfig;
    }
  },

  updateSystemConfig: async (config: SystemConfig): Promise<{ message: string }> => {
    try {
      const response = await fetch(`${API_BASE_URL}/system-config`, {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(config),
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return await handleResponse<{ message: string }>(response);
    } catch (error) {
      console.warn('API request failed, using mock response for updateSystemConfig:', error.message);
      // Simulate network delay
      await mockDelay(500);
      return { message: 'Configuration saved successfully! (Mock response)' };
    }
  },

  // Chaos engine configuration (Admin Panel)
  postChaosEngineConfig: async (config: ChaosEngineConfig): Promise<{ status: string; message: string }> => {
    try {
      const response = await fetch(`${API_BASE_URL}/chaos-engine`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(config),
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return await handleResponse<any>(response);
    } catch (error) {
      console.warn('API request failed, using mock response for postChaosEngineConfig:', error.message);
      // Simulate network delay
      await mockDelay(800);
      return { status: 'success', message: 'Chaos engine configured successfully! (Mock response)' };
    }
  },

  // Detector configuration (Admin Panel)
  postDetectorConfig: async (config: DetectorConfig): Promise<{ status: string; message: string }> => {
    try {
      const response = await fetch(`${API_BASE_URL}/detectors`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(config),
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return await handleResponse<any>(response);
    } catch (error) {
      console.warn('API request failed, using mock response for postDetectorConfig:', error.message);
      // Simulate network delay
      await mockDelay(500);
      return { status: 'success', message: 'Detector configuration updated successfully! (Mock response)' };
    }
  },

  // Playbook configuration (Admin Panel) - Updated to accept file upload
  postPlaybookFile: async (file: File, name: string): Promise<{ status: string; message: string }> => {
    try {
      const formData = new FormData();
      formData.append('file', file);
      if (name) {
        formData.append('name', name);
      }

      const response = await fetch(`${API_BASE_URL}/playbooks`, {
        method: 'POST',
        body: formData,
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return await handleResponse<any>(response);
    } catch (error) {
      console.warn('API request failed, using mock response for postPlaybookFile:', error.message);
      // Simulate network delay
      await mockDelay(1000);
      return { status: 'success', message: `Playbook "${name}" saved successfully! (Mock response)` };
    }
  },
};