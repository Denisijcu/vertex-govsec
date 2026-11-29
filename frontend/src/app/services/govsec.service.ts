import { Injectable, inject } from '@angular/core';
import { HttpClient, HttpParams } from '@angular/common/http';
import { Observable } from 'rxjs';
import { CveListResponse, TriageResponse } from '../models/govsec.model';

@Injectable({ providedIn: 'root' })
export class GovSecService {
  private readonly http = inject(HttpClient);
  private readonly baseUrl = 'http://127.0.0.1:8000/api/v1';

  getCves(q = '', ransomware = 'ALL', limit = 25): Observable<CveListResponse> {
    let params = new HttpParams()
      .set('ransomware', ransomware)
      .set('limit', limit.toString());

    if (q.trim()) {
      params = params.set('q', q.trim());
    }
    return this.http.get<CveListResponse>(`${this.baseUrl}/cves`, { params });
  }

  runTriage(cveId: string): Observable<TriageResponse> {
    return this.http.post<TriageResponse>(`${this.baseUrl}/triage`, { cve_id: cveId });
  }
}