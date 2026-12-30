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
	"testing"

	"github.com/oschwald/geoip2-golang"
	"github.com/oschwald/maxminddb-golang"
)

// currentGeoIPReport finds Metadata by type assertion, so a signature change would silently stop the report.
var _ interface{ Metadata() maxminddb.Metadata } = (*geoip2.Reader)(nil)

type fakeTypedDB struct {
	fakeCountryDB
	meta maxminddb.Metadata
}

func (f fakeTypedDB) Metadata() maxminddb.Metadata { return f.meta }

func TestCurrentGeoIPReport(t *testing.T) {
	prev := geo.Load()
	t.Cleanup(func() { geo.Store(prev) })

	geo.Store(nil)
	if _, ok := currentGeoIPReport(); ok {
		t.Error("reported a database when none is loaded")
	}
	geo.Store(&geoDB{db: fakeCountryDB{code: "DE"}})
	if _, ok := currentGeoIPReport(); ok {
		t.Error("reported a database without metadata")
	}
	geo.Store(&geoDB{db: fakeTypedDB{meta: maxminddb.Metadata{DatabaseType: "DBIP-Country-Lite", BuildEpoch: 1764547200}}})
	r, ok := currentGeoIPReport()
	if !ok || r.Type != "DBIP-Country-Lite" || r.BuiltAt != 1764547200 {
		t.Errorf("report = %+v, %v", r, ok)
	}
	if k := geoIPReportKey("goma:analytics"); k != "goma:analytics:geoip" {
		t.Errorf("key = %q", k)
	}
}
