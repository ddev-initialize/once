package main

import railway "github.com/railwayapp/railway-go-sdk"

func Railway() railway.Project {
	data := railway.Volume("once-data", map[string]any{"region": "us-east4-eqdc4a", "sizeMB": 500})
	once := railway.ServiceNamed("once", railway.ServiceConfig{
		"source":       railway.Github("ddev-initialize/once", map[string]any{"branch": "main", "checkSuites": true}),
		"build":        map[string]any{"builder": "RAILPACK", "buildCommand": "go build -o once ."},
		"start":        "./once",
		"healthcheck":  "/",
		"replicas":     map[string]any{"us-east4-eqdc4a": 1},
		"deploy":       map[string]any{"sleepApplication": true, "restartPolicyType": "ON_FAILURE", "restartPolicyMaxRetries": 2, "drainingSeconds": 10},
		"volumeMounts": map[string]any{"/data": data},
		"env":          map[string]any{"DATA_DIR": "/data"},
	})
	return railway.ProjectNamed("just-analysis", []any{once, data})
}
