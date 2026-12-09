package com.plexicus.demo.controller

import org.springframework.core.io.FileSystemResource
import org.springframework.core.io.Resource
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import org.springframework.web.server.ResponseStatusException
import org.springframework.web.multipart.MultipartFile
import java.io.IOException
import java.nio.file.InvalidPathException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Paths

@RestController
@RequestMapping("/files")
class FileController {

    private val uploadDir: String = "/tmp/uploads"

    /**
     * Stores uploads beneath the configured upload directory.
     */
    @PostMapping("/upload", produces = [MediaType.TEXT_PLAIN_VALUE])
    fun upload(@RequestParam name: String, @RequestParam("file") file: MultipartFile): String {
        val root = Paths.get(uploadDir).toAbsolutePath().normalize()
        val requested = try {
            Paths.get(name)
        } catch (ex: InvalidPathException) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid upload path", ex)
        }
        val resolved = root.resolve(requested).normalize()
        if (requested.isAbsolute || resolved == root || !resolved.startsWith(root)) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid upload path")
        }

        val preliminaryBase = root.toFile().canonicalFile.toPath()
        val preliminaryTarget = resolved.toFile().canonicalFile.toPath()
        if (preliminaryTarget == preliminaryBase || !preliminaryTarget.startsWith(preliminaryBase)) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid upload path")
        }

        Files.createDirectories(root)
        val base = root.parent.toRealPath().resolve(root.fileName)
        if (root.toRealPath() != base) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid upload directory")
        }
        val target = resolved.toFile().canonicalFile.toPath()
        if (target == base || !target.startsWith(base)) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid upload path")
        }
        Files.createDirectories(target.parent)
        val safeTarget = target.parent.toRealPath().resolve(target.fileName)
        if (safeTarget == base || !safeTarget.startsWith(base) || Files.isSymbolicLink(safeTarget)) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid upload path")
        }

        // VULNERABILITY: No extension / content-type allow-list — any binary is
        // accepted. PLEXICUS-RULE: SPRING-UPLOAD-UNRESTRICTED
        Files.write(safeTarget, file.bytes, LinkOption.NOFOLLOW_LINKS)
        return "stored=$resolved"
    }

    /**
     * VULNERABILITY: Serves any file from disk with `inline` disposition and a
     * generic content type — drive-by downloads / reflected file download.
     * PLEXICUS-RULE: SPRING-FILE-NO-CONTENT-DISPOSITION
     */
    @GetMapping("/get")
    fun get(@RequestParam name: String): ResponseEntity<Resource> {
        val requested = try {
            Paths.get(name)
        } catch (_: InvalidPathException) {
            return ResponseEntity.badRequest().build()
        }
        if (requested.isAbsolute || name.isEmpty()) {
            return ResponseEntity.badRequest().build()
        }

        val base = Paths.get(uploadDir).toAbsolutePath().normalize()
        val candidate = base.resolve(requested)
        if (!candidate.normalize().startsWith(base)) {
            return ResponseEntity.badRequest().build()
        }

        val realBase = try {
            base.toRealPath()
        } catch (_: IOException) {
            return ResponseEntity.notFound().build()
        }
        val path = try {
            candidate.toRealPath()
        } catch (_: IOException) {
            return ResponseEntity.notFound().build()
        }
        if (path == realBase || !path.startsWith(realBase)) {
            return ResponseEntity.badRequest().build()
        }

        val resource = FileSystemResource(path)
        val headers = HttpHeaders().apply {
            contentType = MediaType.APPLICATION_OCTET_STREAM
            // Note: no Content-Disposition header set — browsers may render
            // or auto-execute returned content.
        }
        return ResponseEntity.ok().headers(headers).body(resource)
    }
}
