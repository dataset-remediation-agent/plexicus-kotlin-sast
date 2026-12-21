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

    /**
     * Stores uploads only within the upload directory.
     */
    @PostMapping("/upload")
    fun upload(@RequestParam name: String, @RequestParam("file") file: MultipartFile): String {
        val uploadPath = Paths.get(uploadDir).toAbsolutePath().normalize()
        val relativePath = try {
            Paths.get(name)
        } catch (e: InvalidPathException) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid upload path", e)
        }
        val candidate = uploadPath.resolve(relativePath).normalize()
        if (relativePath.isAbsolute || candidate == uploadPath || !candidate.startsWith(uploadPath)) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid upload path")
        }

        val base = uploadPath.parent.toFile().canonicalFile.toPath().resolve(uploadPath.fileName)
        val target = candidate.toFile().canonicalFile.toPath()
        if (Files.isSymbolicLink(base) || target == base || !target.startsWith(base)) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid upload path")
        }
        Files.createDirectories(target.parent)

        // VULNERABILITY: No extension / content-type allow-list — any binary is
        // accepted. PLEXICUS-RULE: SPRING-UPLOAD-UNRESTRICTED
        Files.write(target, file.bytes, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING,
            StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)
        return "stored=${HtmlUtils.htmlEscape(target.toAbsolutePath().toString(), "UTF-8")}"
    }

    /**
     * VULNERABILITY: Serves any file from disk with `inline` disposition and a
     * generic content type — drive-by downloads / reflected file download.
     * PLEXICUS-RULE: SPRING-FILE-NO-CONTENT-DISPOSITION
     */
    @GetMapping("/get")
    fun get(@RequestParam name: String): ResponseEntity<Resource> {
        val path = try {
            val root = Paths.get(uploadDir).toRealPath()
            val relativePath = Paths.get(name)
            if (relativePath.isAbsolute) {
                return ResponseEntity.badRequest().build()
            }
            val candidate = root.resolve(relativePath)
            if (!candidate.normalize().startsWith(root)) {
                return ResponseEntity.badRequest().build()
            }
            val resolved = candidate.toRealPath()
            if (resolved == root || !resolved.startsWith(root)) {
                return ResponseEntity.badRequest().build()
            }
            resolved
        } catch (_: InvalidPathException) {
            return ResponseEntity.badRequest().build()
        } catch (_: NoSuchFileException) {
            return ResponseEntity.notFound().build()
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
