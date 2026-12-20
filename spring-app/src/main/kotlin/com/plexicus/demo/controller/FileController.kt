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
import java.io.File
import org.springframework.web.util.HtmlUtils
import java.nio.file.Files
import java.nio.file.InvalidPathException
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.Paths
import java.nio.file.StandardOpenOption

@RestController
@RequestMapping("/files")
class FileController {

    private val uploadDir: String = "/tmp/uploads"

    @PostMapping("/upload")
    fun upload(@RequestParam name: String, @RequestParam("file") file: MultipartFile): String {
        val base = File(uploadDir).canonicalFile.toPath()
        val relativePath = try {
            Paths.get(name)
        } catch (e: InvalidPathException) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid upload path", e)
        }
        val candidate = base.resolve(relativePath).normalize()
        if (relativePath.isAbsolute || candidate == base || !candidate.startsWith(base)) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid upload path")
        }
        val target = candidate.toFile().canonicalFile.toPath()
        if (target == base || !target.startsWith(base) || Files.isSymbolicLink(target)) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid upload path")
        }
        Files.createDirectories(target.parent)

        // VULNERABILITY: No extension / content-type allow-list — any binary is
        // accepted. PLEXICUS-RULE: SPRING-UPLOAD-UNRESTRICTED
        Files.write(
            target, file.bytes, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING,
            StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS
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
        val requestedPath = try {
            Paths.get(name)
        } catch (_: InvalidPathException) {
            return ResponseEntity.badRequest().build()
        }
        if (name.isEmpty() || requestedPath.isAbsolute) {
            return ResponseEntity.badRequest().build()
        }

        val base = Paths.get(uploadDir)
        val (realBase, realPath) = try {
            val realBase = base.toRealPath()
            realBase to realBase.resolve(requestedPath).toRealPath()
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
