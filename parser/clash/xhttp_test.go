package clash

import (
	"context"
	"testing"

	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badjson"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestXHTTPOptionsBuildKeepsOmittedOptions(t *testing.T) {
	for _, test := range []struct {
		name string
		opts string
		want string
	}{
		{
			name: "defaults",
			opts: `{}`,
			want: `{}`,
		},
		{
			name: "partial reuse settings",
			opts: `{x-padding-bytes: "100-200", reuse-settings: {max-connections: "2", h-keep-alive-period: "30"}}`,
			want: `{"x_padding_bytes":"100-200","xmux":{"max_connections":2,"h_keep_alive_period":30}}`,
		},
		{
			name: "download inherits base",
			opts: `{x-padding-bytes: "100-200", download-settings: {server: dl.example.org}}`,
			want: `{"x_padding_bytes":"100-200","download":{"server":"dl.example.org","server_port":443,"x_padding_bytes":"100-200"}}`,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			var options XHTTPOptions
			require.NoError(t, yaml.Unmarshal([]byte(test.opts), &options))
			transport, err := options.Build(ServerOptions{Server: "example.org", Port: 443}, nil)
			require.NoError(t, err)
			formatted, err := badjson.Omitempty(context.Background(), transport)
			require.NoError(t, err)
			encoded, err := json.Marshal(formatted)
			require.NoError(t, err)
			require.JSONEq(t, test.want, string(encoded))
		})
	}
}
