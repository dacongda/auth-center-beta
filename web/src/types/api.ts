/** 后端统一响应外壳：{ code, data, message }，code === 0 表示成功 */
export interface ApiResponse<T = unknown> {
  code: number;
  data: T;
  message?: string;
}

/** 分页列表响应体（data 部分） */
export interface PageResult<T> {
  items: T[];
  total: number;
}

/** 分页 + 排序查询参数 */
export interface PageQuery {
  page?: number;
  pageSize?: number;
  sortBy?: string;
  sortOrder?: 'asc' | 'desc';
}

/** 通用可索引对象 */
export type Recordable<T = unknown> = Record<string, T>;

/** 上传文件接口返回值 */
export interface UploadResult {
  url: string;
  name?: string;
}
