package pe.edu.institutopolitecnico.apppoli.core.controller;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/core")
public class StatusController {

    @GetMapping("/status")
    public Map<String, String> status() {

        return Map.of(
            "application", "APP_POLI V2",
            "module", "CORE",
            "status", "UP"
        );
    }
}