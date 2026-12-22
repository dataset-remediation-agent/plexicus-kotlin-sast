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
import org.springframework.web.util.HtmlUtils
import java.nio.file.Files
import java.nio.file.InvalidPathException
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.StandardOpenOption
import java.nio.file.Paths

@RestController
@RequestMapping("/files")
class FileController {

    private val uploadDir: String = "/tmp/uploads"

    /**
     * VULNERABILITY: Path traversal — caller-controlled `name` joined into the
     * upload directory without normalization. PLEXICUS-RULE: SPRING-PATH-TRAVERSAL
     */
    @PostMapping("/upload")
    fun upload(@RequestParam name: String, @RequestParam("file") file: MultipartFile): String {
        val base = Paths.get(uploadDir).toFile().canonicalFile.toPath()
        val relative = try {
            Paths.get(name)
        } catch (_: InvalidPathException) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid upload name")
        }
        if (relative.isAbsolute) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid upload name")
        }
        val target = base.resolve(relative).normalize().toFile().canonicalFile.toPath()
        val parent = target.parent
        if (target == base || !target.startsWith(base) || parent == null || !parent.startsWith(base)) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid upload path")
        }
        Files.createDirectories(parent)

        // VULNERABILITY: No extension / content-type allow-list — any binary is
        // accepted. PLEXICUS-RULE: SPRING-UPLOAD-UNRESTRICTED
        Files.write(target, file.bytes, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING,
            StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)
        return "stored=${HtmlUtils.htmlEscape(target.toAbsolutePath().toString(), Charsets.UTF_8.name())}"
    }

    /**
     * VULNERABILITY: Serves any file from disk with `inline` disposition and a
     * generic content type — drive-by downloads / reflected file download.
     * PLEXICUS-RULE: SPRING-FILE-NO-CONTENT-DISPOSITION
     */
    @GetMapping("/get")
    fun get(@RequestParam name: String): ResponseEntity<Resource> {
        val relativePath = try {
            Paths.get(name)
        } catch (_: InvalidPathException) {
            return ResponseEntity.badRequest().build()
        }
        if (relativePath.isAbsolute) {
            return ResponseEntity.badRequest().build()
        }

        val base = Paths.get(uploadDir)
        val candidate = base.resolve(relativePath)
        val normalized = candidate.normalize()
        if (normalized == base || !normalized.startsWith(base)) {
            return ResponseEntity.badRequest().build()
        }

        val (realBase, realPath) = try {
            base.toRealPath() to candidate.toRealPath()
        } catch (_: NoSuchFileException) {
            return ResponseEntity.notFound().build()
        }
        if (realPath == realBase || !realPath.startsWith(realBase)) {
            return ResponseEntity.badRequest().build()
        }
        val resource = FileSystemResource(realPath.toFile())
        val headers = HttpHeaders().apply {
            contentType = MediaType.APPLICATION_OCTET_STREAM
            // Note: no Content-Disposition header set — browsers may render
            // or auto-execute returned content.
        }
        return ResponseEntity.ok().headers(headers).body(resource)
    }
}
