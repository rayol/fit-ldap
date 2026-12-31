package br.edu.ufam.fitldap;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/** Configuration read from environment variables. NAME_FILE may point to a file holding a secret. */
public final class Config {

    private final Map<String, String> values;

    public Config(Map<String, String> values) {
        this.values = values;
    }

    public static Config fromEnvironment() {
        return new Config(System.getenv());
    }

    public String get(String name, String fallback) {
        String value = values.get(name);
        return value == null || value.isBlank() ? fallback : value.trim();
    }

    public String require(String name) {
        String value = get(name, null);
        if (value == null) {
            throw new IllegalArgumentException("Missing required environment variable: " + name);
        }
        return value;
    }

    public String secret(String name) {
        String file = get(name + "_FILE", null);
        if (file == null) {
            return require(name);
        }
        try {
            return Files.readString(Path.of(file)).strip();
        } catch (IOException e) {
            throw new IllegalArgumentException("Could not read " + name + "_FILE=" + file, e);
        }
    }

    public int integer(String name, int fallback) {
        return Integer.parseInt(get(name, Integer.toString(fallback)));
    }

    public boolean flag(String name, boolean fallback) {
        return Boolean.parseBoolean(get(name, Boolean.toString(fallback)));
    }

    public List<String> list(String name, String fallback) {
        return Arrays.stream(get(name, fallback).split(",")).map(String::strip).filter(s -> !s.isEmpty()).toList();
    }
}
