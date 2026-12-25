import { fetchWithAuth } from './api'

export interface ToolRequestPayload {
  node_type: string
  node_label?: string
  vector_id: string
  vector_label: string
  vector_code?: string
  sketch_id?: string
  notes?: string
}

export interface ArsenalMatch {
  tool: string
  where: string
  how: string
}

export interface SuggestedSource {
  name: string
  type: string
  cost: string
}

export interface ToolRequestResponse {
  request_id: string
  created_at: number
  node_type: string
  node_label?: string
  vector_id: string
  vector_label: string
  status: string
  queued_in_redis: boolean
  webhook_sent: boolean
  arsenal_matches: ArsenalMatch[]
  suggested_sources: SuggestedSource[]
  agent_brief: string
}

export const toolRequestService = {
  create: (payload: ToolRequestPayload): Promise<ToolRequestResponse> =>
    fetchWithAuth('/api/tool-requests', {
      method: 'POST',
      body: JSON.stringify(payload)
    }),
  list: (limit = 50): Promise<{ requests: ToolRequestResponse[]; count: number }> =>
    fetchWithAuth(`/api/tool-requests?limit=${limit}`, { method: 'GET' })
}
