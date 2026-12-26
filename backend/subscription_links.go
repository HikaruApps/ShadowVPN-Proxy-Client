package main

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"
)

// SIP002 with either URL-safe Base64 or percent-encoded credentials.
func parseShadowsocksLink(u *url.URL, port int) (Profile, error) {
	if u.Query().Get("plugin") != "" {
		return Profile{}, errors.New("Плагины Shadowsocks не поддерживаются")
	}
	method := u.User.Username()
	password, ok := u.User.Password()
	if !ok {
		decoded, err := decodeBase64(method)
		if err != nil {
			return Profile{}, err
		}
		method, password, ok = strings.Cut(string(decoded), ":")
	}
	if !ok || method == "" || password == "" {
		return Profile{}, errors.New("Некорректная ссылка Shadowsocks")
	}
	profile := newProfile(u.Fragment, map[string]any{"protocol": "shadowsocks", "tag": "proxy",
		"settings": map[string]any{"servers": []any{map[string]any{"address": u.Hostname(), "port": port, "method": method, "password": password}}}})
	if !validOutbound(profile) {
		return Profile{}, errors.New("Неподдерживаемые параметры Shadowsocks")
	}
	return profile, nil
}

// VMess share links encode the v2rayN profile as Base64 JSON.
func parseVMessLink(encoded string) (Profile, error) {
	data, err := decodeBase64(encoded)
	if err != nil {
		return Profile{}, err
	}
	var v map[string]any
	if json.Unmarshal(data, &v) != nil || stringValue(v["add"]) == "" || stringValue(v["id"]) == "" || integerValue(v["port"]) < 1 || integerValue(v["port"]) > 65535 || integerValue(v["aid"]) != 0 {
		return Profile{}, errors.New("Некорректная или устаревшая ссылка VMess")
	}
	q := url.Values{}
	for param, key := range map[string]string{"type": "net", "headerType": "type", "host": "host", "path": "path", "sni": "sni", "fp": "fp", "alpn": "alpn", "serviceName": "path", "authority": "host", "mode": "type"} {
		q.Set(param, stringValue(v[key]))
	}
	security := stringValue(v["tls"])
	if security == "" {
		security = "none"
	}
	if security != "none" && security != "tls" {
		return Profile{}, errors.New("Неподдерживаемая защита VMess")
	}
	if q.Get("type") != "grpc" {
		q.Del("mode")
	}
	stream, err := linkStream(q, security)
	if err != nil {
		return Profile{}, err
	}
	user := map[string]any{"id": stringValue(v["id"]), "security": stringValue(v["scy"])}
	server := map[string]any{"address": stringValue(v["add"]), "port": integerValue(v["port"]), "users": []any{user}}
	profile := newProfile(stringValue(v["ps"]), map[string]any{"protocol": "vmess", "tag": "proxy", "streamSettings": stream, "settings": map[string]any{"vnext": []any{server}}})
	if !validOutbound(profile) {
		return Profile{}, errors.New("Неподдерживаемые параметры VMess")
	}
	return profile, nil
}
