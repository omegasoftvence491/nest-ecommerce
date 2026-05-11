export interface TMeta {
  page: number;
  limit: number;
  totalPage: number;
  total: number;
}

export interface ApiResponse<T> {
  statusCode: number;
  success: boolean;
  message: string;
  data: T;
  meta?: TMeta;
}

export interface ResponsePayload<T> {
  data: T;
  message?: string;
  meta?: TMeta;
  success?: boolean;
  statusCode?: number;
}
