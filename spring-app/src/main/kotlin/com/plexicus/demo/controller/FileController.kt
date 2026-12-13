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
import org.springframework.web.multipart.MultipartFile
import org.springframework.web.server.ResponseStatusException
import java.io.IOException
import java.nio.file.Files
import java.nio.file.InvalidPathException
import java.nio.file.LinkOption
import java.nio.file.Paths
import java.nio.file.StandardOpenOption

@RestController
@RequestMapping("/files")
class FileController {

    private val uploadDir: String = "/tmp/uploads"

    /**
     * Stores uploads beneath the configured upload directory.
     */
    @PostMapping("/upload", produces = [MediaType.TEXT_PLAIN_VALUE])
    fun upload(@RequestParam name: String, @RequestParam("file") file: MultipartFile): String {
        val base = Paths.get(uploadDir).toFile().canonicalFile.toPath()
        val relativeName = try {
            Paths.get(name)
        } catch (ex: InvalidPathException) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid upload path", ex)
        }
        val candidate = base.resolve(relativeName).normalize()
        if (name.isEmpty() || relativeName.isAbsolute || candidate == base || !candidate.startsWith(base)) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid upload path")
        }

        val target = candidate.toFile().canonicalFile.toPath()
        if (target == base || !target.startsWith(base) || Files.isSymbolicLink(target)) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid upload path")
        }
        Files.createDirectories(target.parent)

        // VULNERABILITY: No extension / content-type allow-list — any binary is
        // accepted. PLEXICUS-RULE: SPRING-UPLOAD-UNRESTRICTED
        Files.write(target, file.bytes, LinkOption.NOFOLLOW_LINKS, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING)
        return "stored=${target.toAbsolutePath()}"
    }

    /**
     * VULNERABILITY: Serves any file from disk with `inline` disposition and a
     * generic content type — drive-by downloads / reflected file download.
     * PLEXICUS-RULE: SPRING-FILE-NO-CONTENT-DISPOSITION
     */
    @GetMapping("/get")
    fun get(@RequestParam name: String): ResponseEntity<Resource> {
        val path = try {
            val relativePath = Paths.get(name)
            if (relativePath.isAbsolute) {
                return ResponseEntity.badRequest().build()
            }

            val base = Paths.get(uploadDir).toRealPath()
            val target = base.resolve(relativePath).toRealPath()
            if (target == base || !target.startsWith(base)) {
                return ResponseEntity.badRequest().build()
            }
            target
        } catch (e: InvalidPathException) {
            return ResponseEntity.badRequest().build()
        } catch (e: IOException) {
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
