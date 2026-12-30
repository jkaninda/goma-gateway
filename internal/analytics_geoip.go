/*
 * Copyright 2024 Jonas Kaninda
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 */

package internal

import (
	"context"
	"encoding/json"
	"time"

	"github.com/oschwald/maxminddb-golang"
)

const (
	geoIPReportInterval = time.Minute
	// geoIPReportTTL outlives several missed reports, then drops a stopped gateway's database.
	geoIPReportTTL = 10 * time.Minute
)

// geoIPReport tells analytics consumers which database resolved the countries, so they can credit it.
type geoIPReport struct {
	Type    string `json:"type"`
	BuiltAt int64  `json:"built_at"` // unix seconds
}

func geoIPReportKey(stream string) string { return stream + ":geoip" }

func currentGeoIPReport() (geoIPReport, bool) {
	cur := geo.Load()
	if cur == nil {
		return geoIPReport{}, false
	}
	db, ok := cur.db.(interface{ Metadata() maxminddb.Metadata })
	if !ok {
		return geoIPReport{}, false
	}
	m := db.Metadata()
	return geoIPReport{Type: m.DatabaseType, BuiltAt: int64(m.BuildEpoch)}, m.DatabaseType != ""
}

func (a *analyticsEmitter) reportGeoIPLoop() {
	t := time.NewTicker(geoIPReportInterval)
	defer t.Stop()
	for {
		a.reportGeoIP()
		select {
		case <-a.stop:
			return
		case <-t.C:
		}
	}
}

// reportGeoIP is best-effort: a lost report only costs the consumer a hint.
func (a *analyticsEmitter) reportGeoIP() {
	r, ok := currentGeoIPReport()
	if !ok {
		return
	}
	b, err := json.Marshal(r)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), analyticsWriteTimeout)
	defer cancel()
	if err := a.client.Set(ctx, geoIPReportKey(a.stream), b, geoIPReportTTL).Err(); err != nil {
		logger.Debug("Failed to report the GeoIP database", "error", err)
	}
}
