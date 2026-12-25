import { fetchWithAuth } from './api'

export interface UploadedImageResponse {
  image_id: string
  url: string
  filename: string
  mime: string
  size: number
  width: number
  height: number
  sha256: string
}

export const imageUploadService = {
  upload: (file: File): Promise<UploadedImageResponse> => {
    const form = new FormData()
    form.append('file', file)
    return fetchWithAuth('/api/images/upload', {
      method: 'POST',
      body: form
    })
  }
}
