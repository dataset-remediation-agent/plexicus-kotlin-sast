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
import java.nio.file.Paths
import java.nio.file.StandardOpenOption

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
        val uploadRoot = Paths.get(uploadDir)
        val base = uploadRoot.toFile().canonicalFile.toPath()
        val relativeName = try {
            Paths.get(name)
        } catch (e: InvalidPathException) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid upload path", e)
        }
        val resolved = base.resolve(relativeName).normalize()
        if (Files.isSymbolicLink(uploadRoot) || relativeName.isAbsolute ||
            resolved == base || !resolved.startsWith(base)
        ) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid upload path")
        }

        // New directories have no real path yet. Resolve the nearest existing ancestor.
        var ancestor = resolved
        val checkedPath = run {
            while (ancestor != base) {
                try {
                    return@run ancestor.toRealPath().resolve(ancestor.relativize(resolved))
                } catch (_: NoSuchFileException) {
                    if (Files.isSymbolicLink(ancestor)) {
                        throw ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid upload path")
                    }
                    ancestor = ancestor.parent
                }
            }
            resolved
        }
        val target = checkedPath.toFile().canonicalFile.toPath()
        if (target == base || !target.startsWith(base)) {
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
        val path = try {
            val base = Paths.get(uploadDir).toRealPath()
            val requested = base.resolve(name)
            if (!requested.normalize().startsWith(base)) {
                return ResponseEntity.badRequest().build()
            }
            val resolved = requested.toRealPath()
            if (resolved == base || !resolved.startsWith(base)) {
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
