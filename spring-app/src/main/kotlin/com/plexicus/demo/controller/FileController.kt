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
import org.springframework.web.util.HtmlUtils
import org.springframework.web.multipart.MultipartFile
import java.nio.file.InvalidPathException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.Paths

@RestController
@RequestMapping("/files")
class FileController {

    private val uploadDir: String = "/tmp/uploads"

    /**
     * Stores uploads at a relative path inside the upload directory.
     */
    @PostMapping("/upload")
    fun upload(@RequestParam name: String, @RequestParam("file") file: MultipartFile): String {
        val relative = try {
            Paths.get(name)
        } catch (e: InvalidPathException) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid upload path", e)
        }
        val base = Paths.get(uploadDir).toFile().canonicalFile.toPath()
        val resolved = base.resolve(relative).normalize()
        if (relative.isAbsolute || resolved == base || !resolved.startsWith(base)) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid upload path")
        }
        val target = resolved.toFile().canonicalFile.toPath()
        if (target == base || !target.startsWith(base)) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid upload path")
        }
        Files.createDirectories(target.parent)

        // VULNERABILITY: No extension / content-type allow-list — any binary is
        // accepted. PLEXICUS-RULE: SPRING-UPLOAD-UNRESTRICTED
        Files.write(
            target, file.bytes, LinkOption.NOFOLLOW_LINKS,
            java.nio.file.StandardOpenOption.WRITE,
            java.nio.file.StandardOpenOption.CREATE,
            java.nio.file.StandardOpenOption.TRUNCATE_EXISTING
        )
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
        val uploadPath = Paths.get(uploadDir).toAbsolutePath().normalize()
        val candidate = uploadPath.resolve(relativePath)
        if (relativePath.isAbsolute || !candidate.normalize().startsWith(uploadPath)) {
            return ResponseEntity.badRequest().build()
        }

        val (base, path) = try {
            uploadPath.toRealPath() to candidate.toRealPath()
        } catch (_: NoSuchFileException) {
            return ResponseEntity.notFound().build()
        }
        if (path == base || !path.startsWith(base)) {
            return ResponseEntity.badRequest().build()
        }
        val resource = FileSystemResource(path.toFile())
        val headers = HttpHeaders().apply {
            contentType = MediaType.APPLICATION_OCTET_STREAM
            // Note: no Content-Disposition header set — browsers may render
            // or auto-execute returned content.
        }
        return ResponseEntity.ok().headers(headers).body(resource)
    }
}
